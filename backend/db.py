"""SQLite database helpers for ThreatLens (standard library sqlite3 only)."""

from contextlib import contextmanager
import ipaddress
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from backend import firewall as fw

DEFAULT_DB_PATH = "data/netguard.db"
ATTACK_TYPES = ("DoS", "Probe", "R2L", "U2R")
POLICY_TYPES = ("block", "allowlist", "monitor")
PROPOSED_ACTIONS = ("BLOCK", "INVESTIGATE")
APPROVAL_STATUSES = ("PENDING", "APPROVED", "REJECTED", "EXPIRED")
USER_ROLES = ("ADMIN", "ANALYST")
NOTIFICATION_TYPES = (
    "APPROVAL_CREATED",
    "APPROVAL_APPROVED",
    "APPROVAL_REJECTED",
    "APPROVAL_EXPIRED",
)

HYBRID_COLUMNS: list[tuple[str, str]] = [
    ("anomaly_score", "REAL"),
    ("is_anomalous", "INTEGER DEFAULT 0"),
    ("detection_status", "TEXT"),
    ("detection_source", "TEXT"),
    ("detection_reason", "TEXT"),
]

APPROVAL_REQUEST_MIGRATION_COLUMNS: list[tuple[str, str]] = [
    ("requested_by_user_id", "INTEGER"),
    ("requested_by", "TEXT"),
    ("reviewed_by_user_id", "INTEGER"),
    ("origin", "TEXT NOT NULL DEFAULT 'ADMIN'"),
    ("is_manual_override", "INTEGER NOT NULL DEFAULT 0"),
    ("flow_id", "INTEGER"),
    ("attack_classification", "TEXT"),
    ("confidence", "REAL"),
    ("anomaly_score", "REAL"),
    ("detection_source", "TEXT"),
    ("severity", "TEXT"),
    ("reason", "TEXT"),
    ("block_duration_minutes", "INTEGER"),
    ("is_permanent_block", "INTEGER NOT NULL DEFAULT 0"),
    ("block_expires_at", "TEXT"),
    ("execution_status", "TEXT NOT NULL DEFAULT 'NOT_EXECUTED'"),
    ("executed_at", "TEXT"),
    ("execution_error", "TEXT"),
    ("executed_block_id", "INTEGER"),
    ("backfilled", "INTEGER NOT NULL DEFAULT 0"),
    ("firewall_adapter", "TEXT"),
    ("firewall_status", "TEXT"),
    ("firewall_real_enforcement", "INTEGER NOT NULL DEFAULT 0"),
    ("firewall_error", "TEXT"),
    ("firewall_executed_at", "TEXT"),
    ("rollback_status", "TEXT"),
    ("rollback_at", "TEXT"),
    ("rollback_reason", "TEXT"),
]

BLOCKLIST_MIGRATION_COLUMNS: list[tuple[str, str]] = [
    ("approval_id", "INTEGER"),
    ("enforcement_state", "TEXT NOT NULL DEFAULT 'POLICY_ONLY'"),
    ("firewall_adapter", "TEXT"),
]

APPROVAL_AUDIT_MIGRATION_COLUMNS: list[tuple[str, str]] = [
    ("actor_user_id", "INTEGER"),
    ("actor_username", "TEXT"),
    ("execution_status", "TEXT"),
    ("adapter_name", "TEXT"),
    ("error_detail", "TEXT"),
    ("rollback_info", "TEXT"),
]


class PolicyConflictError(ValueError):
    """Raised when a requested policy conflicts with an existing manual block."""


class ApprovalNotFoundError(LookupError):
    """Raised when an approval request ID does not exist."""


class ApprovalAlertNotFoundError(LookupError):
    """Raised when creating an approval for a non-existent alert ID."""


class ApprovalConflictError(ValueError):
    """Raised on duplicate pending requests or invalid status transitions."""


class ApprovalValidationError(ValueError):
    """Raised when approval inputs (IP, action, expiry) fail validation."""


class ApprovalPermissionError(PermissionError):
    """Raised when the authenticated reviewer's role lacks permission for an approval option."""


ALLOWED_REVIEW_BLOCK_DURATIONS = (5, 15, 30, 60, 360, 1440)


def _format_duration_label(minutes: int | None, permanent: bool) -> str:
    if permanent or minutes is None:
        return "Permanent"
    labels = {
        5: "5 minutes",
        15: "15 minutes",
        30: "30 minutes",
        60: "1 hour",
        360: "6 hours",
        1440: "24 hours",
    }
    return labels.get(int(minutes), f"{int(minutes)} minutes")


class NotificationNotFoundError(LookupError):
    """Raised when a notification ID does not exist."""


class UserAlreadyExistsError(ValueError):
    """Raised when creating a user whose username is already taken."""


class UserNotFoundError(LookupError):
    """Raised when a user ID does not exist."""


class UserValidationError(ValueError):
    """Raised when user/role updates violate security constraints."""


class BootstrapNotAllowedError(PermissionError):
    """Raised when first-admin bootstrap is attempted on a non-empty user table."""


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

            CREATE TABLE IF NOT EXISTS ai_sync_state (
                key TEXT PRIMARY KEY,
                alert_revision INTEGER NOT NULL DEFAULT 0,
                synced_revision INTEGER NOT NULL DEFAULT -1
            );

            INSERT OR IGNORE INTO ai_sync_state (key, alert_revision, synced_revision)
            VALUES ('alerts', 0, -1);

            CREATE TRIGGER IF NOT EXISTS trg_alerts_ai_rev_insert
            AFTER INSERT ON alerts
            BEGIN
                UPDATE ai_sync_state
                SET alert_revision = alert_revision + 1
                WHERE key = 'alerts';
            END;

            CREATE TRIGGER IF NOT EXISTS trg_alerts_ai_rev_update
            AFTER UPDATE ON alerts
            BEGIN
                UPDATE ai_sync_state
                SET alert_revision = alert_revision + 1
                WHERE key = 'alerts';
            END;

            CREATE TRIGGER IF NOT EXISTS trg_alerts_ai_rev_delete
            AFTER DELETE ON alerts
            BEGIN
                UPDATE ai_sync_state
                SET alert_revision = alert_revision + 1
                WHERE key = 'alerts';
            END;

            CREATE TABLE IF NOT EXISTS approval_requests (
                id INTEGER PRIMARY KEY,
                alert_id INTEGER,
                flow_id INTEGER,
                source_ip TEXT NOT NULL,
                proposed_action TEXT NOT NULL CHECK (proposed_action IN ('BLOCK', 'INVESTIGATE')),
                status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
                origin TEXT NOT NULL DEFAULT 'ADMIN' CHECK (origin IN ('ML', 'ADMIN', 'AUTO')),
                is_manual_override INTEGER NOT NULL DEFAULT 0 CHECK (is_manual_override IN (0, 1)),
                attack_classification TEXT,
                confidence REAL,
                anomaly_score REAL,
                detection_source TEXT,
                severity TEXT,
                reason TEXT,
                block_duration_minutes INTEGER,
                is_permanent_block INTEGER NOT NULL DEFAULT 0 CHECK (is_permanent_block IN (0, 1)),
                block_expires_at TEXT,
                execution_status TEXT NOT NULL DEFAULT 'NOT_EXECUTED' CHECK (execution_status IN ('NOT_EXECUTED', 'EXECUTED', 'FAILED', 'SKIPPED')),
                executed_at TEXT,
                execution_error TEXT,
                executed_block_id INTEGER,
                backfilled INTEGER NOT NULL DEFAULT 0 CHECK (backfilled IN (0, 1)),
                requested_at TEXT NOT NULL,
                requested_by_user_id INTEGER,
                requested_by TEXT,
                reviewed_at TEXT,
                reviewed_by_user_id INTEGER,
                reviewed_by TEXT,
                reviewer_note TEXT,
                expires_at TEXT
            );

            CREATE TABLE IF NOT EXISTS approval_audit_history (
                id INTEGER PRIMARY KEY,
                approval_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                previous_status TEXT CHECK (previous_status IS NULL OR previous_status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
                new_status TEXT NOT NULL CHECK (new_status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
                actor TEXT NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL
            );

            DROP INDEX IF EXISTS idx_approval_requests_pending_unique;

            CREATE TRIGGER IF NOT EXISTS trg_approval_audit_no_update
            BEFORE UPDATE ON approval_audit_history
            BEGIN
                SELECT RAISE(ABORT, 'approval_audit_history is append-only and cannot be updated');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_approval_audit_no_delete
            BEFORE DELETE ON approval_audit_history
            BEGIN
                SELECT RAISE(ABORT, 'approval_audit_history is append-only and cannot be deleted');
            END;

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY,
                notification_type TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                related_approval_id INTEGER,
                is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
                created_at TEXT NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_approval_event_unique
            ON notifications(related_approval_id, notification_type)
            WHERE related_approval_id IS NOT NULL;

            CREATE INDEX IF NOT EXISTS idx_notifications_unread_id
            ON notifications(is_read, id DESC);

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('ADMIN', 'ANALYST')),
                is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower
            ON users(LOWER(username));

            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                csrf_token TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                revoked_at TEXT,
                ip_address TEXT,
                user_agent TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

            CREATE TABLE IF NOT EXISTS auth_login_attempts (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                attempted_at TEXT NOT NULL,
                success INTEGER NOT NULL CHECK (success IN (0, 1))
            );

            CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_ts
            ON auth_login_attempts(ip_address, attempted_at DESC);

            CREATE INDEX IF NOT EXISTS idx_login_attempts_user_ts
            ON auth_login_attempts(username, attempted_at DESC);

            CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
            CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
            CREATE INDEX IF NOT EXISTS idx_blocklist_ip ON blocklist(ip);
            CREATE INDEX IF NOT EXISTS idx_ip_policies_ip ON ip_policies(ip);
            CREATE INDEX IF NOT EXISTS idx_policy_audit_ts ON policy_audit(created_at);
            CREATE INDEX IF NOT EXISTS idx_policy_audit_ip ON policy_audit(ip);
            CREATE INDEX IF NOT EXISTS idx_ai_incidents_last_seen ON ai_incidents(last_seen);
            CREATE INDEX IF NOT EXISTS idx_ai_investigations_target ON ai_investigations(target_type, target_id);
            CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON approval_requests(status, id DESC);
            CREATE INDEX IF NOT EXISTS idx_approval_requests_alert_id ON approval_requests(alert_id);
            CREATE INDEX IF NOT EXISTS idx_approval_audit_approval_id ON approval_audit_history(approval_id, id ASC);
            """
        )
        _ensure_columns(conn, "flows", HYBRID_COLUMNS)
        _ensure_columns(conn, "alerts", HYBRID_COLUMNS)
        _ensure_columns(conn, "blocklist", BLOCKLIST_MIGRATION_COLUMNS)
        conn.commit()
        _migrate_approval_requests_nullable_alert(conn)
        _ensure_columns(conn, "approval_requests", APPROVAL_REQUEST_MIGRATION_COLUMNS)
        _ensure_columns(conn, "approval_audit_history", APPROVAL_AUDIT_MIGRATION_COLUMNS)
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_requests_pending_ip_action
            ON approval_requests(source_ip, proposed_action)
            WHERE status = 'PENDING'
            """
        )
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_requests_executed_block_id
            ON approval_requests(executed_block_id)
            WHERE executed_block_id IS NOT NULL
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_requests_origin ON approval_requests(origin, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocklist_approval_id ON blocklist(approval_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_requests_reviewed_by_user_id ON approval_requests(reviewed_by_user_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_audit_actor_user_id ON approval_audit_history(actor_user_id)"
        )
        conn.commit()
        _backfill_active_blocks_in_tx(conn, utc_now())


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


def _deactivate_expired_rows(
    conn: sqlite3.Connection,
    current: datetime,
    *,
    firewall_adapter: fw.FirewallAdapter | None = None,
) -> list[str]:
    """Mark expired active blocklist and ip_policies rows inactive and clear expired adapter rules."""
    expired_ips_cleaned: list[str] = []
    block_rows = conn.execute(
        """
        SELECT id, ip, expires_at, approval_id, enforcement_state, firewall_adapter
        FROM blocklist
        WHERE active = 1 AND expires_at IS NOT NULL
        """
    ).fetchall()
    expired_blocks = [
        dict(r) for r in block_rows if not is_not_expired(r["expires_at"], current)
    ]
    if expired_blocks:
        expired_ids = [int(r["id"]) for r in expired_blocks]
        placeholders = ",".join("?" for _ in expired_ids)
        conn.execute(
            f"""
            UPDATE blocklist
            SET active = 0,
                enforcement_state = CASE
                    WHEN enforcement_state IN ('DRY_RUN', 'MOCK_ENFORCED', 'ENFORCED') THEN 'EXPIRED'
                    ELSE enforcement_state
                END
            WHERE id IN ({placeholders})
            """,
            expired_ids,
        )

        # Clean up firewall adapter rules for IPs that no longer have an active blocklist row.
        now_iso = to_iso(current)
        adapter = firewall_adapter or fw.get_firewall_adapter()
        ips_needing_check = {
            str(r["ip"]) for r in expired_blocks if r.get("firewall_adapter") is not None
        }
        for ip in sorted(ips_needing_check):
            remaining = conn.execute(
                "SELECT expires_at FROM blocklist WHERE ip = ? AND active = 1",
                (ip,),
            ).fetchall()
            still_blocked = any(is_not_expired(r["expires_at"], current) for r in remaining)
            if not still_blocked:
                try:
                    op = adapter.remove_block(ip, reference_id="expiry", now=current)
                    if op.success:
                        expired_ips_cleaned.append(ip)
                except Exception:
                    pass

        for exp_row in expired_blocks:
            block_id = int(exp_row["id"])
            exp_adapter = exp_row.get("firewall_adapter")
            if exp_adapter is None:
                continue
            linked = conn.execute(
                """
                SELECT id, firewall_status FROM approval_requests
                WHERE (id = ? OR executed_block_id = ?)
                  AND firewall_status IN ('DRY_RUN', 'MOCK_ENFORCED', 'ENFORCED')
                """,
                (exp_row.get("approval_id"), block_id),
            ).fetchall()
            for app_row in linked:
                app_id = int(app_row["id"])
                conn.execute(
                    "UPDATE approval_requests SET firewall_status = 'EXPIRED' WHERE id = ?",
                    (app_id,),
                )
                already_logged = conn.execute(
                    """
                    SELECT 1 FROM approval_audit_history
                    WHERE approval_id = ? AND event_type = 'ENFORCEMENT_EXPIRED'
                    LIMIT 1
                    """,
                    (app_id,),
                ).fetchone()
                if already_logged is None:
                    _record_approval_audit(
                        conn,
                        approval_id=app_id,
                        event_type="ENFORCEMENT_EXPIRED",
                        previous_status="APPROVED",
                        new_status="APPROVED",
                        actor="system",
                        execution_status="EXECUTED",
                        adapter_name=str(exp_adapter),
                        note=(
                            f"Temporary block #{block_id} expired at {exp_row['expires_at']}; "
                            f"deactivated policy and cleared rule via {exp_adapter}."
                        ),
                        created_at=now_iso,
                    )

    policy_rows = conn.execute(
        "SELECT id, expires_at FROM ip_policies WHERE active = 1 AND expires_at IS NOT NULL"
    ).fetchall()
    expired_policy_ids = [
        row["id"] for row in policy_rows if not is_not_expired(row["expires_at"], current)
    ]
    if expired_policy_ids:
        placeholders = ",".join("?" for _ in expired_policy_ids)
        conn.execute(
            f"UPDATE ip_policies SET active = 0 WHERE id IN ({placeholders})",
            expired_policy_ids,
        )
    return expired_ips_cleaned


def sync_expired_blocks(
    *,
    now: datetime | None = None,
    firewall_adapter: fw.FirewallAdapter | None = None,
) -> list[str]:
    """Expire stale SQLite blocklist policies and remove expired rules from the firewall adapter."""
    current = now or utc_now()
    adapter = firewall_adapter or fw.get_firewall_adapter()
    with get_connection() as conn:
        with _immediate_tx(conn):
            cleaned = _deactivate_expired_rows(conn, current, firewall_adapter=adapter)
    if hasattr(adapter, "expire_stale"):
        adapter.expire_stale(now=current)
    return cleaned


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


def _migrate_approval_requests_nullable_alert(conn: sqlite3.Connection) -> None:
    """Rebuild legacy approval_requests only if alert_id still carries a NOT NULL constraint."""
    cols = conn.execute("PRAGMA table_info(approval_requests)").fetchall()
    alert_col = next((c for c in cols if c["name"] == "alert_id"), None)
    if alert_col is None or int(alert_col["notnull"]) == 0:
        return

    existing_names = [str(c["name"]) for c in cols]
    with _immediate_tx(conn):
        conn.execute(
            """
            CREATE TABLE approval_requests_new (
                id INTEGER PRIMARY KEY,
                alert_id INTEGER,
                flow_id INTEGER,
                source_ip TEXT NOT NULL,
                proposed_action TEXT NOT NULL CHECK (proposed_action IN ('BLOCK', 'INVESTIGATE')),
                status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
                origin TEXT NOT NULL DEFAULT 'ADMIN' CHECK (origin IN ('ML', 'ADMIN', 'AUTO')),
                is_manual_override INTEGER NOT NULL DEFAULT 0 CHECK (is_manual_override IN (0, 1)),
                attack_classification TEXT,
                confidence REAL,
                anomaly_score REAL,
                detection_source TEXT,
                severity TEXT,
                reason TEXT,
                block_duration_minutes INTEGER,
                is_permanent_block INTEGER NOT NULL DEFAULT 0 CHECK (is_permanent_block IN (0, 1)),
                block_expires_at TEXT,
                execution_status TEXT NOT NULL DEFAULT 'NOT_EXECUTED' CHECK (execution_status IN ('NOT_EXECUTED', 'EXECUTED', 'FAILED', 'SKIPPED')),
                executed_at TEXT,
                execution_error TEXT,
                executed_block_id INTEGER,
                backfilled INTEGER NOT NULL DEFAULT 0 CHECK (backfilled IN (0, 1)),
                requested_at TEXT NOT NULL,
                requested_by_user_id INTEGER,
                requested_by TEXT,
                reviewed_at TEXT,
                reviewed_by_user_id INTEGER,
                reviewed_by TEXT,
                reviewer_note TEXT,
                expires_at TEXT
            )
            """
        )
        col_list = ", ".join(existing_names)
        conn.execute(
            f"INSERT INTO approval_requests_new ({col_list}) SELECT {col_list} FROM approval_requests"
        )
        conn.execute("DROP TABLE approval_requests")
        conn.execute("ALTER TABLE approval_requests_new RENAME TO approval_requests")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON approval_requests(status, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approval_requests_alert_id ON approval_requests(alert_id)"
        )


def _apply_block_in_tx(
    conn: sqlite3.Connection,
    *,
    ip: str,
    reason: str,
    minutes: int | None,
    blocked_by: str,
    current: datetime,
    update_existing: bool = False,
    actor_source: str = "admin",
    audit_action_override: str | None = None,
    approval_id: int | None = None,
    preserve_manual_block: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Insert or update an active blocklist entry and record policy_audit inside an open transaction."""
    blocked_at = to_iso(current)
    expires_at = (
        to_iso(current + timedelta(minutes=minutes)) if minutes is not None else None
    )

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
        if preserve_manual_block and top.get("blocked_by") == "admin":
            return top, False
        if update_existing or (
            blocked_by == "admin" and top.get("blocked_by") != "admin"
        ):
            conn.execute(
                """
                UPDATE blocklist
                SET reason = ?, blocked_at = ?, expires_at = ?, blocked_by = ?,
                    approval_id = COALESCE(?, approval_id)
                WHERE id = ?
                """,
                (reason, blocked_at, expires_at, blocked_by, approval_id, top["id"]),
            )
            updated_row = conn.execute(
                "SELECT * FROM blocklist WHERE id = ?", (top["id"],)
            ).fetchone()
            if blocked_by == "admin" or audit_action_override is not None:
                _record_audit(
                    conn,
                    ip=ip,
                    action_type=audit_action_override
                    or ("block_update" if top.get("blocked_by") == "admin" else "block"),
                    reason=reason,
                    created_at=blocked_at,
                    expires_at=expires_at,
                    active=1,
                    source=actor_source,
                )
            return dict(updated_row), True
        return top, False

    cur = conn.execute(
        """
        INSERT INTO blocklist (
            ip, reason, blocked_at, expires_at, blocked_by, active, approval_id
        )
        VALUES (?, ?, ?, ?, ?, 1, ?)
        """,
        (ip, reason, blocked_at, expires_at, blocked_by, approval_id),
    )
    if blocked_by == "admin" or audit_action_override is not None:
        _record_audit(
            conn,
            ip=ip,
            action_type=audit_action_override or "block",
            reason=reason,
            created_at=blocked_at,
            expires_at=expires_at,
            active=1,
            source=actor_source,
        )
    new_row = conn.execute(
        "SELECT * FROM blocklist WHERE id = ?",
        (cur.lastrowid,),
    ).fetchone()
    return dict(new_row), True


def _record_manual_override_approval_in_tx(
    conn: sqlite3.Connection,
    *,
    block_row: dict[str, Any],
    ip: str,
    reason: str,
    minutes: int | None,
    blocked_at: str,
    expires_at: str | None,
    actor_source: str,
    actor_user_id: int | None,
    action_label: str,
    firewall_adapter_name: str | None = None,
    firewall_status: str = "NOT_ENFORCED",
    firewall_real_enforcement: bool = False,
    firewall_executed_at: str | None = None,
) -> int:
    """Create or update an APPROVED/EXECUTED manual override audit record linked to a direct block."""
    block_id = int(block_row["id"])
    existing = conn.execute(
        "SELECT id FROM approval_requests WHERE executed_block_id = ?",
        (block_id,),
    ).fetchone()
    if existing is not None:
        approval_id = int(existing["id"])
        conn.execute(
            """
            UPDATE approval_requests
            SET reason = ?, block_duration_minutes = ?, is_permanent_block = ?, block_expires_at = ?,
                reviewed_at = ?, reviewed_by_user_id = ?, reviewed_by = ?, reviewer_note = ?,
                expires_at = ?, executed_at = ?,
                firewall_adapter = COALESCE(?, firewall_adapter),
                firewall_status = ?,
                firewall_real_enforcement = ?,
                firewall_error = NULL,
                firewall_executed_at = COALESCE(?, firewall_executed_at),
                rollback_status = 'NONE'
            WHERE id = ?
            """,
            (
                reason,
                minutes,
                1 if expires_at is None else 0,
                expires_at,
                blocked_at,
                actor_user_id,
                actor_source,
                reason,
                expires_at,
                blocked_at,
                firewall_adapter_name,
                firewall_status,
                1 if firewall_real_enforcement else 0,
                firewall_executed_at,
                approval_id,
            ),
        )
        _record_approval_audit(
            conn,
            approval_id=approval_id,
            event_type="MANUAL_OVERRIDE_UPDATED",
            previous_status="APPROVED",
            new_status="APPROVED",
            actor=actor_source,
            actor_user_id=actor_user_id,
            actor_username=actor_source if actor_user_id is not None else None,
            execution_status="EXECUTED",
            adapter_name=firewall_adapter_name,
            note=f"Emergency manual block updated ({action_label}, adapter={firewall_adapter_name or 'none'}, status={firewall_status}): {reason}",
            created_at=blocked_at,
        )
        return approval_id

    alert_row = conn.execute(
        """
        SELECT id, flow_id, attack_type, confidence, anomaly_score, detection_source, severity
        FROM alerts
        WHERE src_ip = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (ip,),
    ).fetchone()

    cur = conn.execute(
        """
        INSERT INTO approval_requests (
            alert_id, flow_id, source_ip, proposed_action, status,
            origin, is_manual_override, attack_classification, confidence,
            anomaly_score, detection_source, severity, reason,
            block_duration_minutes, is_permanent_block, block_expires_at,
            execution_status, executed_at,
            execution_error, executed_block_id, backfilled,
            firewall_adapter, firewall_status, firewall_real_enforcement,
            firewall_error, firewall_executed_at, rollback_status,
            requested_at, requested_by_user_id, requested_by,
            reviewed_at, reviewed_by_user_id, reviewed_by, reviewer_note, expires_at
        )
        VALUES (
            ?, ?, ?, 'BLOCK', 'APPROVED',
            'ADMIN', 1, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?,
            'EXECUTED', ?,
            NULL, ?, 0,
            ?, ?, ?,
            NULL, ?, 'NONE',
            ?, ?, ?,
            ?, ?, ?, ?, ?
        )
        """,
        (
            int(alert_row["id"]) if alert_row is not None else None,
            int(alert_row["flow_id"]) if alert_row is not None else None,
            ip,
            alert_row["attack_type"] if alert_row is not None else None,
            alert_row["confidence"] if alert_row is not None else None,
            alert_row["anomaly_score"] if alert_row is not None else None,
            alert_row["detection_source"] if alert_row is not None else None,
            alert_row["severity"] if alert_row is not None else None,
            reason,
            minutes,
            1 if expires_at is None else 0,
            expires_at,
            blocked_at,
            block_id,
            firewall_adapter_name,
            firewall_status,
            1 if firewall_real_enforcement else 0,
            firewall_executed_at,
            blocked_at,
            actor_user_id,
            actor_source,
            blocked_at,
            actor_user_id,
            actor_source,
            reason,
            expires_at,
        ),
    )
    approval_id = int(cur.lastrowid)
    conn.execute(
        "UPDATE blocklist SET approval_id = ? WHERE id = ?",
        (approval_id, block_id),
    )
    _record_approval_audit(
        conn,
        approval_id=approval_id,
        event_type="MANUAL_OVERRIDE",
        previous_status=None,
        new_status="APPROVED",
        actor=actor_source,
        actor_user_id=actor_user_id,
        actor_username=actor_source if actor_user_id is not None else None,
        execution_status="EXECUTED",
        adapter_name=firewall_adapter_name,
        note=(
            f"Emergency manual block applied directly by {actor_source} "
            f"(adapter={firewall_adapter_name or 'none'}, status={firewall_status}): {reason}"
        ),
        created_at=blocked_at,
    )
    return approval_id


def add_block(
    ip: str,
    reason: str,
    minutes: int | None,
    blocked_by: str,
    now: datetime | None = None,
    update_existing: bool = False,
    actor_source: str = "admin",
    actor_user_id: int | None = None,
    create_override_record: bool = True,
    firewall_adapter: fw.FirewallAdapter | None = None,
    protected_ips: Any = None,
) -> tuple[dict[str, Any], bool]:
    """Create a temporary or permanent block; direct admin blocks sync via firewall adapter safely."""
    current = now or utc_now()
    blocked_at = to_iso(current)
    expires_at = (
        to_iso(current + timedelta(minutes=minutes)) if minutes is not None else None
    )
    adapter = firewall_adapter or fw.get_firewall_adapter()

    with get_connection() as conn:
        with _immediate_tx(conn):
            conn.execute("SAVEPOINT admin_block_exec")
            block_row, changed = _apply_block_in_tx(
                conn,
                ip=ip,
                reason=reason,
                minutes=minutes,
                blocked_by=blocked_by,
                current=current,
                update_existing=update_existing,
                actor_source=actor_source,
            )
            fw_adapter_name: str | None = None
            fw_status = "POLICY_ONLY"
            fw_real = False
            fw_ts: str | None = None

            if blocked_by == "admin" and changed:
                try:
                    op = adapter.add_block(
                        ip,
                        minutes,
                        reason,
                        reference_id="admin_override",
                        protected_ips=protected_ips,
                        now=current,
                    )
                except fw.ProtectedIPError:
                    conn.execute("ROLLBACK TO SAVEPOINT admin_block_exec")
                    conn.execute("RELEASE SAVEPOINT admin_block_exec")
                    raise
                except Exception as exc:
                    conn.execute("ROLLBACK TO SAVEPOINT admin_block_exec")
                    conn.execute("RELEASE SAVEPOINT admin_block_exec")
                    raise fw.FirewallError(str(exc)) from exc

                if not op.success:
                    conn.execute("ROLLBACK TO SAVEPOINT admin_block_exec")
                    conn.execute("RELEASE SAVEPOINT admin_block_exec")
                    raise fw.FirewallError(op.error or "Firewall adapter rejected block.")

                fw_adapter_name = op.adapter_name
                fw_status = op.firewall_status
                fw_real = op.real_enforcement
                fw_ts = op.timestamp
                try:
                    conn.execute(
                        "UPDATE blocklist SET enforcement_state = ?, firewall_adapter = ? WHERE id = ?",
                        (fw_status, fw_adapter_name, block_row["id"]),
                    )
                except Exception:
                    try:
                        adapter.remove_block(ip, reference_id="admin_override_rollback", now=current)
                    except Exception:
                        pass
                    conn.execute("ROLLBACK TO SAVEPOINT admin_block_exec")
                    conn.execute("RELEASE SAVEPOINT admin_block_exec")
                    raise

            if changed and blocked_by == "admin" and create_override_record:
                try:
                    _record_manual_override_approval_in_tx(
                        conn,
                        block_row=block_row,
                        ip=ip,
                        reason=reason,
                        minutes=minutes,
                        blocked_at=blocked_at,
                        expires_at=expires_at,
                        actor_source=actor_source,
                        actor_user_id=actor_user_id,
                        action_label="update" if update_existing else "block",
                        firewall_adapter_name=fw_adapter_name,
                        firewall_status=fw_status,
                        firewall_real_enforcement=fw_real,
                        firewall_executed_at=fw_ts,
                    )
                except Exception:
                    if fw_adapter_name is not None:
                        try:
                            adapter.remove_block(ip, reference_id="admin_override_rollback", now=current)
                        except Exception:
                            pass
                    conn.execute("ROLLBACK TO SAVEPOINT admin_block_exec")
                    conn.execute("RELEASE SAVEPOINT admin_block_exec")
                    raise

            conn.execute("RELEASE SAVEPOINT admin_block_exec")
            refreshed = conn.execute(
                "SELECT * FROM blocklist WHERE id = ?", (block_row["id"],)
            ).fetchone()
            if refreshed is not None:
                block_row = dict(refreshed)
    return block_row, changed


def unblock_ip(
    ip: str,
    source: str = "admin",
    now: datetime | None = None,
    firewall_adapter: fw.FirewallAdapter | None = None,
) -> int:
    """Deactivate all active blocklist entries for an IP and remove firewall rule idempotently."""
    current = now or utc_now()
    ts = to_iso(current)
    adapter = firewall_adapter or fw.get_firewall_adapter()
    with get_connection() as conn:
        with _immediate_tx(conn):
            conn.execute("SAVEPOINT unblock_exec")
            existing = conn.execute(
                "SELECT id, reason FROM blocklist WHERE ip = ? AND active = 1 ORDER BY id DESC",
                (ip,),
            ).fetchall()
            cur = conn.execute(
                """
                UPDATE blocklist
                SET active = 0,
                    enforcement_state = CASE
                        WHEN enforcement_state IN ('DRY_RUN', 'MOCK_ENFORCED', 'ENFORCED') THEN 'REMOVED'
                        ELSE enforcement_state
                    END
                WHERE ip = ? AND active = 1
                """,
                (ip,),
            )
            if cur.rowcount > 0:
                try:
                    op = adapter.remove_block(ip, reference_id="unblock", now=current)
                except Exception as exc:
                    conn.execute("ROLLBACK TO SAVEPOINT unblock_exec")
                    conn.execute("RELEASE SAVEPOINT unblock_exec")
                    raise fw.FirewallError(str(exc)) from exc
                if not op.success:
                    conn.execute("ROLLBACK TO SAVEPOINT unblock_exec")
                    conn.execute("RELEASE SAVEPOINT unblock_exec")
                    raise fw.FirewallError(op.error or "Firewall adapter failed to remove block.")

                last_reason = existing[0]["reason"] if existing else "Manual unblock"
                _record_audit(
                    conn,
                    ip=ip,
                    action_type="unblock",
                    reason=f"Removed block ({last_reason}) via {op.adapter_name}",
                    created_at=ts,
                    expires_at=None,
                    active=0,
                    source=source,
                )
            conn.execute("RELEASE SAVEPOINT unblock_exec")
            return cur.rowcount


def upsert_traffic_policy(
    ip: str,
    policy_type: str,
    reason: str,
    minutes: int | None,
    force: bool = False,
    now: datetime | None = None,
    actor_source: str = "admin",
    actor_user_id: int | None = None,
    firewall_adapter: fw.FirewallAdapter | None = None,
    protected_ips: Any = None,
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
            actor_source=actor_source,
            actor_user_id=actor_user_id,
            firewall_adapter=firewall_adapter,
            protected_ips=protected_ips,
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
                    source=actor_source,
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
                SET reason = ?, created_at = ?, expires_at = ?, created_by = ?
                WHERE id = ?
                """,
                (reason, created_at, expires_at, actor_source, row_id),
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
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (ip, policy_type, reason, created_at, expires_at, actor_source),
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
            source=actor_source,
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
    ip: str,
    policy_type: str,
    now: datetime | None = None,
    actor_source: str = "admin",
    firewall_adapter: fw.FirewallAdapter | None = None,
) -> int:
    """Deactivate an active 'block', 'allowlist', or 'monitor' policy and record audit."""
    if policy_type not in POLICY_TYPES:
        raise ValueError(f"Unsupported policy_type: {policy_type!r}")
    if policy_type == "block":
        return unblock_ip(
            ip, source=actor_source, now=now, firewall_adapter=firewall_adapter
        )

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
                source=actor_source,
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


def get_ai_sync_state() -> dict[str, int]:
    """Return persistent SQLite alert trigger revision and incident counts."""
    with get_connection() as conn:
        sync_row = conn.execute(
            "SELECT alert_revision, synced_revision FROM ai_sync_state WHERE key = 'alerts'"
        ).fetchone()
        alert_count = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
        incident_count = int(
            conn.execute("SELECT COUNT(*) FROM ai_incidents").fetchone()[0]
        )
    if sync_row is None:
        return {
            "alert_revision": 0,
            "synced_revision": -1,
            "alert_count": alert_count,
            "incident_count": incident_count,
        }
    return {
        "alert_revision": int(sync_row["alert_revision"]),
        "synced_revision": int(sync_row["synced_revision"]),
        "alert_count": alert_count,
        "incident_count": incident_count,
    }


def mark_ai_sync_revision(revision: int) -> None:
    """Persist the alert_revision processed by correlation."""
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO ai_sync_state (key, alert_revision, synced_revision)
            VALUES ('alerts', ?, ?)
            ON CONFLICT(key) DO UPDATE SET synced_revision = excluded.synced_revision
            """,
            (revision, revision),
        )


def prune_stale_ai_incidents(active_correlation_keys: list[str]) -> int:
    """Remove stale ai_incidents whose correlation keys no longer exist."""
    with get_connection() as conn:
        if not active_correlation_keys:
            cur = conn.execute("DELETE FROM ai_incidents")
            return cur.rowcount

        existing = conn.execute("SELECT id, correlation_key FROM ai_incidents").fetchall()
        active_set = set(active_correlation_keys)
        stale_ids = [
            row["id"] for row in existing if row["correlation_key"] not in active_set
        ]
        if not stale_ids:
            return 0
        placeholders = ",".join("?" for _ in stale_ids)
        cur = conn.execute(
            f"DELETE FROM ai_incidents WHERE id IN ({placeholders})", stale_ids
        )
        return cur.rowcount


def get_alerts_with_flow_context(limit: int = 200) -> list[dict[str, Any]]:
    """Return newest `limit` alerts in chronological order with associated flow fields."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM (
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
                ORDER BY a.ts DESC, a.id DESC
                LIMIT ?
            ) AS recent
            ORDER BY recent.ts ASC, recent.id ASC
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


@contextmanager
def _immediate_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Acquire an immediate SQLite write lock so check-then-update transitions are atomic."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    else:
        conn.commit()


def _record_approval_audit(
    conn: sqlite3.Connection,
    *,
    approval_id: int,
    event_type: str,
    previous_status: str | None,
    new_status: str,
    actor: str,
    actor_user_id: int | None = None,
    actor_username: str | None = None,
    execution_status: str | None = None,
    adapter_name: str | None = None,
    error_detail: str | None = None,
    rollback_info: str | None = None,
    note: str | None,
    created_at: str,
) -> dict[str, Any]:
    """Append an immutable audit row inside the active transaction."""
    cur = conn.execute(
        """
        INSERT INTO approval_audit_history (
            approval_id, event_type, previous_status, new_status,
            actor, actor_user_id, actor_username,
            execution_status, adapter_name, error_detail, rollback_info,
            note, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            approval_id,
            event_type,
            previous_status,
            new_status,
            actor,
            actor_user_id,
            actor_username,
            execution_status,
            adapter_name,
            error_detail,
            rollback_info,
            note,
            created_at,
        ),
    )
    row = conn.execute(
        "SELECT * FROM approval_audit_history WHERE id = ?",
        (cur.lastrowid,),
    ).fetchone()
    return dict(row)


def _create_approval_notification(
    conn: sqlite3.Connection,
    *,
    approval_id: int,
    notification_type: str,
    title: str,
    message: str,
    created_at: str,
) -> None:
    """Insert an idempotent in-app notification for an approval lifecycle event."""
    conn.execute(
        """
        INSERT OR IGNORE INTO notifications (
            notification_type, title, message, related_approval_id, is_read, created_at
        )
        VALUES (?, ?, ?, ?, 0, ?)
        """,
        (notification_type, title, message, approval_id, created_at),
    )


def _expire_pending_approvals(conn: sqlite3.Connection, current: datetime) -> int:
    """Atomically mark expired PENDING approval requests EXPIRED and append audit + notification."""
    now_iso = to_iso(current)
    pending_rows = conn.execute(
        """
        SELECT id, alert_id, source_ip, proposed_action, expires_at
        FROM approval_requests
        WHERE status = 'PENDING' AND expires_at IS NOT NULL
        ORDER BY id ASC
        """
    ).fetchall()
    expired_count = 0
    for row in pending_rows:
        if is_not_expired(row["expires_at"], current):
            continue
        cur = conn.execute(
            """
            UPDATE approval_requests
            SET status = 'EXPIRED', execution_status = 'SKIPPED', firewall_status = 'SKIPPED'
            WHERE id = ? AND status = 'PENDING'
            """,
            (row["id"],),
        )
        if cur.rowcount == 1:
            approval_id = int(row["id"])
            _record_approval_audit(
                conn,
                approval_id=approval_id,
                event_type="EXPIRED",
                previous_status="PENDING",
                new_status="EXPIRED",
                actor="system",
                execution_status="SKIPPED",
                note="Approval request expired before human review; block action and firewall enforcement skipped.",
                created_at=now_iso,
            )
            alert_suffix = (
                f" (alert #{row['alert_id']})" if row["alert_id"] is not None else ""
            )
            _create_approval_notification(
                conn,
                approval_id=approval_id,
                notification_type="APPROVAL_EXPIRED",
                title=f"Approval #{approval_id} Expired",
                message=(
                    f"{row['proposed_action']} request for {row['source_ip']}"
                    f"{alert_suffix} expired before human review."
                ),
                created_at=now_iso,
            )
            expired_count += 1
    return expired_count


def _format_approval_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["is_manual_override"] = bool(data.get("is_manual_override", 0))
    data["is_permanent_block"] = bool(data.get("is_permanent_block", 0))
    data["backfilled"] = bool(data.get("backfilled", 0))
    data["firewall_real_enforcement"] = bool(data.get("firewall_real_enforcement", 0))
    if not data.get("origin"):
        data["origin"] = "ADMIN"
    if not data.get("execution_status"):
        data["execution_status"] = "NOT_EXECUTED"
    if not data.get("firewall_status"):
        data["firewall_status"] = "NOT_ENFORCED"
    return data


def _fetch_approval_detail_in_tx(
    conn: sqlite3.Connection, approval_id: int
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM approval_requests WHERE id = ?",
        (approval_id,),
    ).fetchone()
    if row is None:
        return None
    audit_rows = conn.execute(
        """
        SELECT * FROM approval_audit_history
        WHERE approval_id = ?
        ORDER BY id ASC
        """,
        (approval_id,),
    ).fetchall()
    detail = _format_approval_row(row)
    detail["audit_history"] = [dict(a) for a in audit_rows]
    return detail


def _backfill_active_blocks_in_tx(
    conn: sqlite3.Connection, current: datetime
) -> int:
    """Idempotently create historical APPROVED/EXECUTED records for active unlinked blocks."""
    with _immediate_tx(conn):
        _deactivate_expired_rows(conn, current)
        rows = conn.execute(
            """
            SELECT b.*
            FROM blocklist AS b
            LEFT JOIN approval_requests AS ar
                ON ar.executed_block_id = b.id
            WHERE b.active = 1 AND ar.id IS NULL
            ORDER BY b.id ASC
            """
        ).fetchall()
        if not rows:
            return 0

        now_iso = to_iso(current)
        count = 0
        for row in rows:
            if not is_not_expired(row["expires_at"], current):
                continue
            block_id = int(row["id"])
            ip = str(row["ip"])
            blocked_by = str(row["blocked_by"] or "auto")
            origin = "ADMIN" if blocked_by == "admin" else "AUTO"
            is_override = 1 if origin == "ADMIN" else 0
            blocked_at = str(row["blocked_at"] or now_iso)
            reason = str(row["reason"] or f"Historical {origin} blocklist entry")

            alert_row = conn.execute(
                """
                SELECT id, flow_id, attack_type, confidence, anomaly_score, detection_source, severity
                FROM alerts
                WHERE src_ip = ? AND ts <= ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (ip, blocked_at),
            ).fetchone()
            if alert_row is None:
                alert_row = conn.execute(
                    """
                    SELECT id, flow_id, attack_type, confidence, anomaly_score, detection_source, severity
                    FROM alerts
                    WHERE src_ip = ?
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (ip,),
                ).fetchone()

            reviewer = "admin" if origin == "ADMIN" else "auto-policy"
            if origin == "ADMIN":
                audit_src = conn.execute(
                    """
                    SELECT source FROM policy_audit
                    WHERE ip = ? AND action_type IN ('block', 'block_update') AND created_at <= ?
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (ip, blocked_at),
                ).fetchone()
                if audit_src is not None and audit_src["source"]:
                    reviewer = str(audit_src["source"])

            block_exp = row["expires_at"]
            cur = conn.execute(
                """
                INSERT INTO approval_requests (
                    alert_id, flow_id, source_ip, proposed_action, status,
                    origin, is_manual_override, attack_classification, confidence,
                    anomaly_score, detection_source, severity, reason,
                    block_duration_minutes, is_permanent_block, block_expires_at,
                    execution_status, executed_at,
                    execution_error, executed_block_id, backfilled,
                    requested_at, requested_by_user_id, requested_by,
                    reviewed_at, reviewed_by_user_id, reviewed_by, reviewer_note, expires_at
                )
                VALUES (
                    ?, ?, ?, 'BLOCK', 'APPROVED',
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    NULL, ?, ?,
                    'EXECUTED', ?,
                    NULL, ?, 1,
                    ?, NULL, ?,
                    ?, NULL, ?, ?, ?
                )
                """,
                (
                    int(alert_row["id"]) if alert_row is not None else None,
                    int(alert_row["flow_id"]) if alert_row is not None else None,
                    ip,
                    origin,
                    is_override,
                    alert_row["attack_type"] if alert_row is not None else None,
                    alert_row["confidence"] if alert_row is not None else None,
                    alert_row["anomaly_score"] if alert_row is not None else None,
                    alert_row["detection_source"] if alert_row is not None else None,
                    alert_row["severity"] if alert_row is not None else None,
                    reason,
                    1 if block_exp is None else 0,
                    block_exp,
                    blocked_at,
                    block_id,
                    blocked_at,
                    reviewer,
                    blocked_at,
                    reviewer,
                    f"Historical/backfilled {origin} blocklist entry (#{block_id})",
                    block_exp,
                ),
            )
            approval_id = int(cur.lastrowid)
            conn.execute(
                "UPDATE blocklist SET approval_id = ? WHERE id = ?",
                (approval_id, block_id),
            )
            _record_approval_audit(
                conn,
                approval_id=approval_id,
                event_type="BACKFILLED",
                previous_status=None,
                new_status="APPROVED",
                actor="system",
                note=(
                    f"Historical/backfilled {origin} blocklist entry (#{block_id}) "
                    f"recorded without re-executing block."
                ),
                created_at=now_iso,
            )
            count += 1
        return count


def backfill_active_blocks(*, now: datetime | None = None) -> int:
    """Public idempotent migration helper to backfill unlinked active blocklist entries."""
    current = now or utc_now()
    with get_connection() as conn:
        return _backfill_active_blocks_in_tx(conn, current)


def _normalize_ip_strict(raw: str, label: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ApprovalValidationError(f"{label} must not be empty.")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ApprovalValidationError(f"Invalid IPv4 or IPv6 address for {label}.") from exc


def create_approval_request(
    *,
    alert_id: int,
    proposed_action: str,
    source_ip: str | None = None,
    expires_in_minutes: int | None = None,
    block_duration_minutes: int | None = None,
    note: str | None = None,
    requested_by: str = "system",
    requested_by_user_id: int | None = None,
    origin: str = "ADMIN",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a persistent PENDING approval request enriched from alert metadata."""
    if proposed_action not in PROPOSED_ACTIONS:
        raise ApprovalValidationError(
            f"Unsupported proposed_action {proposed_action!r}. Must be BLOCK or INVESTIGATE."
        )
    if expires_in_minutes is not None and expires_in_minutes <= 0:
        raise ApprovalValidationError("expires_in_minutes must be greater than zero.")
    if block_duration_minutes is not None and block_duration_minutes <= 0:
        raise ApprovalValidationError("block_duration_minutes must be greater than zero.")

    normalized_input_ip = (
        _normalize_ip_strict(source_ip, "source_ip") if source_ip is not None else None
    )
    current = now or utc_now()
    requested_at = to_iso(current)
    expires_at = (
        to_iso(current + timedelta(minutes=expires_in_minutes))
        if expires_in_minutes is not None
        else None
    )
    resolved_duration = (
        block_duration_minutes
        if block_duration_minutes is not None
        else (15 if proposed_action == "BLOCK" else None)
    )

    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)

            alert_row = conn.execute(
                """
                SELECT id, flow_id, src_ip, attack_type, confidence,
                       anomaly_score, detection_source, severity, detection_reason
                FROM alerts
                WHERE id = ?
                """,
                (alert_id,),
            ).fetchone()
            if alert_row is None:
                raise ApprovalAlertNotFoundError(f"Alert {alert_id} was not found.")

            alert_ip = _normalize_ip_strict(str(alert_row["src_ip"] or ""), "alert src_ip")
            if normalized_input_ip is not None and normalized_input_ip != alert_ip:
                raise ApprovalValidationError(
                    f"source_ip ({normalized_input_ip}) does not match alert {alert_id} source IP ({alert_ip})."
                )
            resolved_ip = normalized_input_ip or alert_ip

            existing = conn.execute(
                """
                SELECT id FROM approval_requests
                WHERE source_ip = ? AND proposed_action = ? AND status = 'PENDING'
                """,
                (resolved_ip, proposed_action),
            ).fetchone()
            if existing is not None:
                detail = _fetch_approval_detail_in_tx(conn, int(existing["id"]))
                assert detail is not None
                detail["already_exists"] = True
                return detail

            resolved_reason = note or alert_row["detection_reason"] or (
                f"{proposed_action} requested for alert #{alert_id} ({alert_row['attack_type']})"
            )

            try:
                cur = conn.execute(
                    """
                    INSERT INTO approval_requests (
                        alert_id, flow_id, source_ip, proposed_action, status,
                        origin, is_manual_override, attack_classification, confidence,
                        anomaly_score, detection_source, severity, reason,
                        block_duration_minutes, execution_status, backfilled,
                        requested_at, requested_by_user_id, requested_by,
                        reviewed_at, reviewed_by_user_id, reviewed_by, reviewer_note, expires_at
                    )
                    VALUES (
                        ?, ?, ?, ?, 'PENDING',
                        ?, 0, ?, ?,
                        ?, ?, ?, ?,
                        ?, 'NOT_EXECUTED', 0,
                        ?, ?, ?,
                        NULL, NULL, NULL, NULL, ?
                    )
                    """,
                    (
                        alert_id,
                        int(alert_row["flow_id"]) if alert_row["flow_id"] is not None else None,
                        resolved_ip,
                        proposed_action,
                        origin,
                        alert_row["attack_type"],
                        alert_row["confidence"],
                        alert_row["anomaly_score"],
                        alert_row["detection_source"],
                        alert_row["severity"],
                        resolved_reason,
                        resolved_duration,
                        requested_at,
                        requested_by_user_id,
                        requested_by,
                        expires_at,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raced = conn.execute(
                    """
                    SELECT id FROM approval_requests
                    WHERE source_ip = ? AND proposed_action = ? AND status = 'PENDING'
                    """,
                    (resolved_ip, proposed_action),
                ).fetchone()
                if raced is not None:
                    detail = _fetch_approval_detail_in_tx(conn, int(raced["id"]))
                    assert detail is not None
                    detail["already_exists"] = True
                    return detail
                raise ApprovalConflictError(
                    f"A PENDING {proposed_action} approval request already exists for IP {resolved_ip}."
                ) from exc

            approval_id = int(cur.lastrowid)
            _record_approval_audit(
                conn,
                approval_id=approval_id,
                event_type="CREATED",
                previous_status=None,
                new_status="PENDING",
                actor=requested_by,
                actor_user_id=requested_by_user_id,
                actor_username=requested_by if requested_by_user_id is not None else None,
                note=note,
                created_at=requested_at,
            )
            _create_approval_notification(
                conn,
                approval_id=approval_id,
                notification_type="APPROVAL_CREATED",
                title=f"Approval #{approval_id} Requested",
                message=(
                    f"New {proposed_action} request for {resolved_ip} "
                    f"(alert #{alert_id}) awaiting human review."
                ),
                created_at=requested_at,
            )
            detail = _fetch_approval_detail_in_tx(conn, approval_id)
            assert detail is not None
            detail["already_exists"] = False
            return detail


def create_or_get_ml_block_approval(
    *,
    alert_id: int,
    flow_id: int,
    source_ip: str,
    attack_classification: str,
    confidence: float,
    anomaly_score: float | None,
    detection_source: str,
    severity: str,
    reason: str,
    block_duration_minutes: int = 15,
    expires_in_minutes: int | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], bool]:
    """Create a PENDING ML BLOCK candidate or return the existing PENDING one without blocking."""
    resolved_ip = _normalize_ip_strict(source_ip, "source_ip")
    current = now or utc_now()
    requested_at = to_iso(current)
    expires_at = (
        to_iso(current + timedelta(minutes=expires_in_minutes))
        if expires_in_minutes is not None
        else None
    )

    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)

            existing = conn.execute(
                """
                SELECT id FROM approval_requests
                WHERE source_ip = ? AND proposed_action = 'BLOCK' AND status = 'PENDING'
                """,
                (resolved_ip,),
            ).fetchone()
            if existing is not None:
                detail = _fetch_approval_detail_in_tx(conn, int(existing["id"]))
                assert detail is not None
                detail["already_exists"] = True
                return detail, False

            cur = conn.execute(
                """
                INSERT INTO approval_requests (
                    alert_id, flow_id, source_ip, proposed_action, status,
                    origin, is_manual_override, attack_classification, confidence,
                    anomaly_score, detection_source, severity, reason,
                    block_duration_minutes, execution_status, backfilled,
                    requested_at, requested_by_user_id, requested_by,
                    reviewed_at, reviewed_by_user_id, reviewed_by, reviewer_note, expires_at
                )
                VALUES (
                    ?, ?, ?, 'BLOCK', 'PENDING',
                    'ML', 0, ?, ?,
                    ?, ?, ?, ?,
                    ?, 'NOT_EXECUTED', 0,
                    ?, NULL, 'ml_engine',
                    NULL, NULL, NULL, NULL, ?
                )
                """,
                (
                    alert_id,
                    flow_id,
                    resolved_ip,
                    attack_classification,
                    confidence,
                    anomaly_score,
                    detection_source,
                    severity,
                    reason,
                    block_duration_minutes,
                    requested_at,
                    expires_at,
                ),
            )
            approval_id = int(cur.lastrowid)
            _record_approval_audit(
                conn,
                approval_id=approval_id,
                event_type="CREATED",
                previous_status=None,
                new_status="PENDING",
                actor="ml_engine",
                note=reason,
                created_at=requested_at,
            )
            _create_approval_notification(
                conn,
                approval_id=approval_id,
                notification_type="APPROVAL_CREATED",
                title=f"ML Block Proposal #{approval_id}",
                message=(
                    f"ML proposed BLOCK for {resolved_ip} "
                    f"({attack_classification} at {confidence:.1%}, alert #{alert_id})."
                ),
                created_at=requested_at,
            )
            detail = _fetch_approval_detail_in_tx(conn, approval_id)
            assert detail is not None
            return detail, True


def list_approval_requests(
    *,
    status: str | None = None,
    origin: str | None = None,
    alert_id: int | None = None,
    limit: int = 100,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Expire stale pending approvals and return summary counts plus filtered requests."""
    if status is not None and status not in APPROVAL_STATUSES:
        raise ApprovalValidationError(f"Unsupported approval status filter: {status!r}")
    if origin is not None and origin not in ("ML", "ADMIN", "AUTO"):
        raise ApprovalValidationError(f"Unsupported approval origin filter: {origin!r}")
    current = now or utc_now()

    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)

            count_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM approval_requests GROUP BY status"
            ).fetchall()
            counts_by_status = {r["status"]: int(r["cnt"]) for r in count_rows}

            clauses: list[str] = []
            params: list[Any] = []
            if status is not None:
                clauses.append("status = ?")
                params.append(status)
            if origin is not None:
                clauses.append("origin = ?")
                params.append(origin)
            if alert_id is not None:
                clauses.append("alert_id = ?")
                params.append(alert_id)
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

            rows = conn.execute(
                f"""
                SELECT * FROM approval_requests
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                (*params, limit),
            ).fetchall()
            items = [_format_approval_row(r) for r in rows]

    return {
        "total": sum(counts_by_status.values()),
        "pending_count": counts_by_status.get("PENDING", 0),
        "approved_count": counts_by_status.get("APPROVED", 0),
        "rejected_count": counts_by_status.get("REJECTED", 0),
        "expired_count": counts_by_status.get("EXPIRED", 0),
        "approvals": items,
    }


def get_approval_request_detail(
    approval_id: int,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return approval request details with chronological audit history (expiring if past due)."""
    current = now or utc_now()
    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)
            detail = _fetch_approval_detail_in_tx(conn, approval_id)
    if detail is None:
        raise ApprovalNotFoundError(f"Approval request {approval_id} was not found.")
    return detail


def _execute_approved_block_step(
    conn: sqlite3.Connection,
    *,
    approval_id: int,
    row: sqlite3.Row,
    selected_minutes: int | None,
    permanent: bool,
    reviewed_by: str,
    reviewed_by_user_id: int | None,
    reviewed_at: str,
    current: datetime,
    firewall_adapter: fw.FirewallAdapter | None = None,
    protected_ips: Any = None,
) -> tuple[str, int | None, str | None]:
    """Apply SQLite policy state and controlled firewall adapter enforcement atomically & idempotently."""
    adapter = firewall_adapter or fw.get_firewall_adapter()

    # Idempotency guard: if already executed (and not rolled back), do not duplicate policy/firewall rules.
    if (
        str(row["execution_status"] or "") == "EXECUTED"
        and str(row["rollback_status"] or "NONE") != "ROLLED_BACK"
    ):
        existing_bid = (
            int(row["executed_block_id"])
            if row["executed_block_id"] is not None
            else None
        )
        return "EXECUTED", existing_bid, None

    minutes = None if permanent else int(selected_minutes if selected_minutes is not None else 15)
    duration_label = _format_duration_label(minutes, permanent)
    classification = row["attack_classification"] or "Approved threat"
    conf_text = (
        f" ({float(row['confidence']):.1%})" if row["confidence"] is not None else ""
    )
    block_reason = (
        row["reason"]
        or f"Approved {row['origin']} block: {classification}{conf_text}"
    )
    source_ip = str(row["source_ip"])

    conn.execute("SAVEPOINT block_exec")
    op: fw.FirewallOperationResult | None = None
    adapter_applied = False
    try:
        block_row, changed = _apply_block_in_tx(
            conn,
            ip=source_ip,
            reason=block_reason,
            minutes=minutes,
            blocked_by="ml_approved",
            current=current,
            update_existing=True,
            actor_source=reviewed_by,
            audit_action_override="approval_block",
            approval_id=approval_id,
            preserve_manual_block=True,
        )
        if changed or not adapter.get_status(source_ip, now=current).enforced:
            op = adapter.add_block(
                source_ip,
                minutes,
                block_reason,
                reference_id=f"approval:{approval_id}",
                protected_ips=protected_ips,
                now=current,
            )
            if not op.success:
                raise fw.FirewallError(op.error or "Firewall adapter returned failure.")
            adapter_applied = True
        else:
            existing_status = adapter.get_status(source_ip, now=current)
            op = fw.FirewallOperationResult(
                success=True,
                adapter_name=adapter.adapter_name,
                action="add_block",
                ip=source_ip,
                blocked=True,
                duration_minutes=minutes,
                expires_at=block_row.get("expires_at"),
                reason=block_reason,
                timestamp=reviewed_at,
                dry_run=existing_status.dry_run,
                real_enforcement=existing_status.real_enforcement,
                already_applied=True,
                detail="Preserved active manual admin block and existing firewall rule.",
            )
    except Exception as exc:
        conn.execute("ROLLBACK TO SAVEPOINT block_exec")
        conn.execute("RELEASE SAVEPOINT block_exec")
        err_msg = str(exc) or "Block execution failed"
        rollback_msg = (
            f"Rolled back SQLite blocklist write after {adapter.adapter_name} adapter failure."
        )
        conn.execute(
            """
            UPDATE approval_requests
            SET execution_status = 'FAILED',
                execution_error = ?,
                firewall_adapter = ?,
                firewall_status = 'FAILED',
                firewall_real_enforcement = 0,
                firewall_error = ?,
                rollback_status = 'ROLLED_BACK',
                rollback_at = ?,
                rollback_reason = ?
            WHERE id = ?
            """,
            (
                err_msg,
                adapter.adapter_name,
                err_msg,
                reviewed_at,
                rollback_msg,
                approval_id,
            ),
        )
        _record_approval_audit(
            conn,
            approval_id=approval_id,
            event_type="EXECUTION_FAILED",
            previous_status="APPROVED",
            new_status="APPROVED",
            actor=reviewed_by,
            actor_user_id=reviewed_by_user_id,
            actor_username=reviewed_by,
            execution_status="FAILED",
            adapter_name=adapter.adapter_name,
            error_detail=err_msg,
            rollback_info=rollback_msg,
            note=(
                f"Block execution failed via {adapter.adapter_name} "
                f"(selected duration: {duration_label}): {err_msg}. {rollback_msg}"
            ),
            created_at=reviewed_at,
        )
        return "FAILED", None, err_msg

    # Persist post-adapter SQLite policy & approval telemetry; compensate adapter on DB error.
    try:
        block_id = int(block_row["id"])
        conn.execute(
            "UPDATE blocklist SET enforcement_state = ?, firewall_adapter = ? WHERE id = ?",
            (op.firewall_status, op.adapter_name, block_id),
        )
        resulting_expires_at = block_row["expires_at"]
        resulting_permanent = resulting_expires_at is None
        expiry_text = (
            "Permanent (expires_at=NULL)"
            if resulting_permanent
            else f"expires at {resulting_expires_at}"
        )
        mode_note = (
            "dry-run (real OS firewall disabled)"
            if op.dry_run
            else "simulated mock enforcement (real OS firewall disabled)"
        )
        exec_note = (
            f"Applied SQLite blocklist policy #{block_id} and {op.adapter_name} {mode_note} "
            f"for {source_ip} (duration: {duration_label}, {expiry_text})."
            if changed
            else f"Manual admin block #{block_id} already active for {source_ip} ({expiry_text}); preserved override ({op.adapter_name})."
        )
        existing_link = conn.execute(
            "SELECT id FROM approval_requests WHERE executed_block_id = ? AND id != ?",
            (block_id, approval_id),
        ).fetchone()
        linked_block_id = block_id if existing_link is None else None
        conn.execute(
            """
            UPDATE approval_requests
            SET execution_status = 'EXECUTED',
                executed_at = ?,
                execution_error = NULL,
                block_expires_at = ?,
                is_permanent_block = ?,
                executed_block_id = COALESCE(executed_block_id, ?),
                firewall_adapter = ?,
                firewall_status = ?,
                firewall_real_enforcement = ?,
                firewall_error = NULL,
                firewall_executed_at = ?,
                rollback_status = 'NONE',
                rollback_at = NULL,
                rollback_reason = NULL
            WHERE id = ?
            """,
            (
                reviewed_at,
                resulting_expires_at,
                1 if resulting_permanent else 0,
                linked_block_id,
                op.adapter_name,
                op.firewall_status,
                1 if op.real_enforcement else 0,
                op.timestamp,
                approval_id,
            ),
        )
        _record_approval_audit(
            conn,
            approval_id=approval_id,
            event_type="EXECUTED",
            previous_status="APPROVED",
            new_status="APPROVED",
            actor=reviewed_by,
            actor_user_id=reviewed_by_user_id,
            actor_username=reviewed_by,
            execution_status="EXECUTED",
            adapter_name=op.adapter_name,
            note=exec_note,
            created_at=reviewed_at,
        )
        conn.execute("RELEASE SAVEPOINT block_exec")
        return "EXECUTED", block_id, None
    except Exception as exc:
        err_msg = str(exc) or "Post-adapter database commit failed"
        rb_status = "ROLLED_BACK"
        rb_info = f"Rolled back SQLite write and skipped {adapter.adapter_name} rule."
        if adapter_applied:
            try:
                rb_op = adapter.remove_block(
                    source_ip,
                    reference_id=f"compensating_rollback:{approval_id}",
                    now=current,
                )
                if rb_op.success:
                    rb_info = f"Removed {adapter.adapter_name} rule for {source_ip} after DB persistence error."
                else:
                    rb_status = "ROLLBACK_FAILED"
                    rb_info = f"Failed to compensate {adapter.adapter_name} rule for {source_ip}: {rb_op.error}"
            except Exception as rb_exc:
                rb_status = "ROLLBACK_FAILED"
                rb_info = f"Compensating {adapter.adapter_name} remove_block raised: {rb_exc}"
        conn.execute("ROLLBACK TO SAVEPOINT block_exec")
        conn.execute("RELEASE SAVEPOINT block_exec")
        conn.execute(
            """
            UPDATE approval_requests
            SET execution_status = 'FAILED',
                execution_error = ?,
                firewall_adapter = ?,
                firewall_status = ?,
                firewall_real_enforcement = 0,
                firewall_error = ?,
                rollback_status = ?,
                rollback_at = ?,
                rollback_reason = ?
            WHERE id = ?
            """,
            (
                err_msg,
                adapter.adapter_name,
                "ROLLED_BACK" if rb_status == "ROLLED_BACK" else "FAILED",
                err_msg,
                rb_status,
                reviewed_at,
                rb_info,
                approval_id,
            ),
        )
        _record_approval_audit(
            conn,
            approval_id=approval_id,
            event_type="EXECUTION_FAILED",
            previous_status="APPROVED",
            new_status="APPROVED",
            actor=reviewed_by,
            actor_user_id=reviewed_by_user_id,
            actor_username=reviewed_by,
            execution_status="FAILED",
            adapter_name=adapter.adapter_name,
            error_detail=err_msg,
            rollback_info=rb_info,
            note=f"Post-adapter persistence failed: {err_msg}. {rb_info}",
            created_at=reviewed_at,
        )
        return "FAILED", None, err_msg


def execute_approved_block(
    approval_id: int,
    *,
    executed_by: str,
    executed_by_user_id: int | None = None,
    firewall_adapter: fw.FirewallAdapter | None = None,
    protected_ips: Any = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Idempotently execute (or retry failed) enforcement for an already-APPROVED BLOCK request."""
    if not executed_by or not executed_by.strip():
        raise ApprovalValidationError("Authenticated actor identity is required.")
    current = now or utc_now()
    ts = to_iso(current)

    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise ApprovalNotFoundError(f"Approval request {approval_id} was not found.")
            if row["status"] != "APPROVED":
                raise ApprovalConflictError(
                    f"Approval request {approval_id} has status {row['status']}; only APPROVED requests can execute."
                )
            if row["proposed_action"] != "BLOCK":
                raise ApprovalValidationError(
                    f"Approval request {approval_id} is {row['proposed_action']}; only BLOCK requests reach firewall enforcement."
                )
            if (
                row["execution_status"] == "EXECUTED"
                and str(row["rollback_status"] or "NONE") != "ROLLED_BACK"
            ):
                detail = _fetch_approval_detail_in_tx(conn, approval_id)
                assert detail is not None
                return detail

            _execute_approved_block_step(
                conn,
                approval_id=approval_id,
                row=row,
                selected_minutes=row["block_duration_minutes"],
                permanent=bool(row["is_permanent_block"]),
                reviewed_by=executed_by,
                reviewed_by_user_id=executed_by_user_id,
                reviewed_at=ts,
                current=current,
                firewall_adapter=firewall_adapter,
                protected_ips=protected_ips,
            )
            detail = _fetch_approval_detail_in_tx(conn, approval_id)
            assert detail is not None
            return detail


def rollback_approved_block(
    approval_id: int,
    *,
    rolled_back_by: str,
    rolled_back_by_user_id: int | None = None,
    reason: str | None = None,
    firewall_adapter: fw.FirewallAdapter | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Roll back an executed APPROVED BLOCK enforcement via the firewall adapter & SQLite policy state."""
    if not rolled_back_by or not rolled_back_by.strip():
        raise ApprovalValidationError("Authenticated actor identity is required.")
    current = now or utc_now()
    ts = to_iso(current)
    adapter = firewall_adapter or fw.get_firewall_adapter()
    clean_reason = (reason or "Operator-initiated enforcement rollback").strip()

    with get_connection() as conn:
        with _immediate_tx(conn):
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise ApprovalNotFoundError(f"Approval request {approval_id} was not found.")
            if row["status"] != "APPROVED" or row["proposed_action"] != "BLOCK":
                raise ApprovalConflictError(
                    f"Approval request {approval_id} ({row['status']} / {row['proposed_action']}) cannot be rolled back."
                )
            if row["execution_status"] != "EXECUTED":
                raise ApprovalConflictError(
                    f"Approval request {approval_id} has execution_status={row['execution_status']} and is not currently enforced."
                )
            if str(row["rollback_status"] or "") == "ROLLED_BACK":
                detail = _fetch_approval_detail_in_tx(conn, approval_id)
                assert detail is not None
                return detail

            ip = str(row["source_ip"])
            try:
                op = adapter.remove_block(
                    ip, reference_id=f"rollback:{approval_id}", now=current
                )
            except Exception as exc:
                err_msg = str(exc) or "Firewall adapter rollback failed."
                conn.execute(
                    """
                    UPDATE approval_requests
                    SET rollback_status = 'ROLLBACK_FAILED',
                        rollback_at = ?,
                        rollback_reason = ?
                    WHERE id = ?
                    """,
                    (ts, err_msg, approval_id),
                )
                _record_approval_audit(
                    conn,
                    approval_id=approval_id,
                    event_type="ENFORCEMENT_ROLLBACK_FAILED",
                    previous_status="APPROVED",
                    new_status="APPROVED",
                    actor=rolled_back_by,
                    actor_user_id=rolled_back_by_user_id,
                    actor_username=rolled_back_by,
                    execution_status="EXECUTED",
                    adapter_name=adapter.adapter_name,
                    error_detail=err_msg,
                    rollback_info=f"Rollback failed via {adapter.adapter_name}: {err_msg}",
                    note=f"Rollback failed via {adapter.adapter_name} for {ip}: {err_msg}",
                    created_at=ts,
                )
                detail = _fetch_approval_detail_in_tx(conn, approval_id)
                assert detail is not None
                return detail

            if not op.success:
                err_msg = op.error or "Firewall adapter refused rollback."
                conn.execute(
                    """
                    UPDATE approval_requests
                    SET rollback_status = 'ROLLBACK_FAILED',
                        rollback_at = ?,
                        rollback_reason = ?
                    WHERE id = ?
                    """,
                    (ts, err_msg, approval_id),
                )
                _record_approval_audit(
                    conn,
                    approval_id=approval_id,
                    event_type="ENFORCEMENT_ROLLBACK_FAILED",
                    previous_status="APPROVED",
                    new_status="APPROVED",
                    actor=rolled_back_by,
                    actor_user_id=rolled_back_by_user_id,
                    actor_username=rolled_back_by,
                    execution_status="EXECUTED",
                    adapter_name=op.adapter_name,
                    error_detail=err_msg,
                    rollback_info=f"Rollback failed via {op.adapter_name}: {err_msg}",
                    note=f"Rollback failed via {op.adapter_name} for {ip}: {err_msg}",
                    created_at=ts,
                )
                detail = _fetch_approval_detail_in_tx(conn, approval_id)
                assert detail is not None
                return detail

            # Deactivate linked blocklist row(s) cleanly and record policy audit.
            block_id = row["executed_block_id"]
            if block_id is not None:
                deact = conn.execute(
                    """
                    UPDATE blocklist
                    SET active = 0, enforcement_state = 'ROLLED_BACK'
                    WHERE id = ? AND active = 1
                    """,
                    (int(block_id),),
                )
            else:
                deact = conn.execute(
                    """
                    UPDATE blocklist
                    SET active = 0, enforcement_state = 'ROLLED_BACK'
                    WHERE approval_id = ? AND active = 1
                    """,
                    (approval_id,),
                )
            if deact.rowcount > 0:
                _record_audit(
                    conn,
                    ip=ip,
                    action_type="rollback",
                    reason=f"Rolled back approval #{approval_id} via {op.adapter_name}: {clean_reason}",
                    created_at=ts,
                    expires_at=None,
                    active=0,
                    source=rolled_back_by,
                )

            rb_info = (
                f"Removed {op.adapter_name} rule and deactivated SQLite blocklist policy for {ip}: {clean_reason}"
            )
            conn.execute(
                """
                UPDATE approval_requests
                SET firewall_adapter = ?,
                    firewall_status = 'ROLLED_BACK',
                    firewall_real_enforcement = 0,
                    rollback_status = 'ROLLED_BACK',
                    rollback_at = ?,
                    rollback_reason = ?
                WHERE id = ?
                """,
                (op.adapter_name, ts, rb_info, approval_id),
            )
            _record_approval_audit(
                conn,
                approval_id=approval_id,
                event_type="ENFORCEMENT_ROLLED_BACK",
                previous_status="APPROVED",
                new_status="APPROVED",
                actor=rolled_back_by,
                actor_user_id=rolled_back_by_user_id,
                actor_username=rolled_back_by,
                execution_status="EXECUTED",
                adapter_name=op.adapter_name,
                rollback_info=rb_info,
                note=rb_info,
                created_at=ts,
            )
            detail = _fetch_approval_detail_in_tx(conn, approval_id)
            assert detail is not None
            return detail


def review_approval_request(
    approval_id: int,
    *,
    decision: str,
    reviewer_note: str | None = None,
    block_duration_minutes: int | None = None,
    permanent: bool = False,
    reviewed_by: str,
    reviewed_by_user_id: int | None = None,
    reviewer_role: str | None = None,
    firewall_adapter: fw.FirewallAdapter | None = None,
    protected_ips: Any = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Atomically approve (applying reviewer-selected block duration) or reject a PENDING request."""
    if decision not in ("APPROVED", "REJECTED"):
        raise ApprovalValidationError(f"Unsupported review decision: {decision!r}")
    if not reviewed_by or not reviewed_by.strip():
        raise ApprovalValidationError("Authenticated reviewer identity is required.")
    if permanent and block_duration_minutes is not None:
        raise ApprovalValidationError(
            "Cannot specify both permanent=True and block_duration_minutes."
        )
    if block_duration_minutes is not None and block_duration_minutes not in ALLOWED_REVIEW_BLOCK_DURATIONS:
        raise ApprovalValidationError(
            "block_duration_minutes must be one of 5, 15, 30, 60, 360, or 1440."
        )
    if decision == "REJECTED" and (permanent or block_duration_minutes is not None):
        raise ApprovalValidationError(
            "Block duration options cannot be supplied when rejecting a request."
        )
    if decision == "APPROVED" and permanent and reviewer_role is not None and reviewer_role != "ADMIN":
        raise ApprovalPermissionError(
            "Administrator (ADMIN) privileges are required for permanent blocks."
        )

    current = now or utc_now()
    reviewed_at = to_iso(current)

    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)

            row = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise ApprovalNotFoundError(f"Approval request {approval_id} was not found.")

            current_status = row["status"]
            if current_status != "PENDING":
                raise ApprovalConflictError(
                    f"Approval request {approval_id} is {current_status} and cannot be reviewed."
                )

            if decision == "APPROVED" and row["proposed_action"] != "BLOCK" and (
                permanent or block_duration_minutes is not None
            ):
                raise ApprovalValidationError(
                    "Block duration options apply only to BLOCK approval requests."
                )

            if decision == "APPROVED" and row["proposed_action"] == "BLOCK":
                resolved_permanent = bool(permanent)
                if resolved_permanent:
                    resolved_minutes: int | None = None
                elif block_duration_minutes is not None:
                    resolved_minutes = int(block_duration_minutes)
                else:
                    resolved_minutes = (
                        int(row["block_duration_minutes"])
                        if row["block_duration_minutes"] is not None
                        else 15
                    )
                dur_label = _format_duration_label(resolved_minutes, resolved_permanent)
                computed_expiry = (
                    "Permanent (expires_at=NULL)"
                    if resolved_permanent
                    else f"expires at {to_iso(current + timedelta(minutes=resolved_minutes))}"
                )
                decision_audit_note = (
                    f"{reviewer_note} | Duration: {dur_label} ({computed_expiry})"
                    if reviewer_note
                    else f"Selected duration: {dur_label} ({computed_expiry})"
                )
            else:
                resolved_permanent = False
                resolved_minutes = row["block_duration_minutes"]
                decision_audit_note = reviewer_note

            next_exec_status = "SKIPPED" if decision == "REJECTED" else "NOT_EXECUTED"
            next_fw_status = "SKIPPED" if decision == "REJECTED" else "NOT_ENFORCED"
            cur = conn.execute(
                """
                UPDATE approval_requests
                SET status = ?, execution_status = ?, firewall_status = ?, reviewed_at = ?,
                    reviewed_by_user_id = ?, reviewed_by = ?, reviewer_note = ?,
                    block_duration_minutes = ?, is_permanent_block = ?
                WHERE id = ? AND status = 'PENDING'
                """,
                (
                    decision,
                    next_exec_status,
                    next_fw_status,
                    reviewed_at,
                    reviewed_by_user_id,
                    reviewed_by,
                    reviewer_note,
                    resolved_minutes,
                    1 if resolved_permanent else 0,
                    approval_id,
                ),
            )
            if cur.rowcount != 1:
                raise ApprovalConflictError(
                    f"Approval request {approval_id} was modified concurrently and cannot be reviewed."
                )

            _record_approval_audit(
                conn,
                approval_id=approval_id,
                event_type=decision,
                previous_status="PENDING",
                new_status=decision,
                actor=reviewed_by,
                actor_user_id=reviewed_by_user_id,
                actor_username=reviewed_by,
                execution_status=next_exec_status,
                note=decision_audit_note,
                created_at=reviewed_at,
            )

            if decision == "APPROVED":
                if row["proposed_action"] == "BLOCK":
                    _execute_approved_block_step(
                        conn,
                        approval_id=approval_id,
                        row=row,
                        selected_minutes=resolved_minutes,
                        permanent=resolved_permanent,
                        reviewed_by=reviewed_by,
                        reviewed_by_user_id=reviewed_by_user_id,
                        reviewed_at=reviewed_at,
                        current=current,
                        firewall_adapter=firewall_adapter,
                        protected_ips=protected_ips,
                    )
                else:
                    conn.execute(
                        "UPDATE approval_requests SET execution_status = 'SKIPPED', firewall_status = 'SKIPPED' WHERE id = ?",
                        (approval_id,),
                    )
                    _record_approval_audit(
                        conn,
                        approval_id=approval_id,
                        event_type="EXECUTION_SKIPPED",
                        previous_status="APPROVED",
                        new_status="APPROVED",
                        actor=reviewed_by,
                        actor_user_id=reviewed_by_user_id,
                        actor_username=reviewed_by,
                        execution_status="SKIPPED",
                        note="INVESTIGATE proposal approved; firewall adapter skipped (no block applied).",
                        created_at=reviewed_at,
                    )

            alert_suffix = (
                f" (alert #{row['alert_id']})" if row["alert_id"] is not None else ""
            )
            _create_approval_notification(
                conn,
                approval_id=approval_id,
                notification_type=f"APPROVAL_{decision}",
                title=f"Approval #{approval_id} {decision.title()}",
                message=(
                    f"{row['proposed_action']} request for {row['source_ip']}"
                    f"{alert_suffix} was {decision.lower()} by {reviewed_by}."
                ),
                created_at=reviewed_at,
            )
            detail = _fetch_approval_detail_in_tx(conn, approval_id)
            assert detail is not None
            return detail


def _format_notification_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "notification_type": str(row["notification_type"]),
        "title": str(row["title"]),
        "message": str(row["message"]),
        "related_approval_id": (
            int(row["related_approval_id"])
            if row["related_approval_id"] is not None
            else None
        ),
        "approval_exists": bool(row["approval_exists"]),
        "is_read": bool(row["is_read"]),
        "created_at": str(row["created_at"]),
    }


def list_notifications(
    *,
    unread_only: bool = False,
    limit: int = 50,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return newest in-app notifications first alongside total and unread counts."""
    current = now or utc_now()
    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)

            counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END), 0) AS unread_count
                FROM notifications
                """
            ).fetchone()
            where_sql = "WHERE n.is_read = 0" if unread_only else ""
            rows = conn.execute(
                f"""
                SELECT
                    n.*,
                    CASE WHEN a.id IS NOT NULL THEN 1 ELSE 0 END AS approval_exists
                FROM notifications AS n
                LEFT JOIN approval_requests AS a
                    ON n.related_approval_id = a.id
                {where_sql}
                ORDER BY n.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    return {
        "total": int(counts["total"]) if counts is not None else 0,
        "unread_count": int(counts["unread_count"]) if counts is not None else 0,
        "notifications": [_format_notification_row(r) for r in rows],
    }


def get_unread_notification_count(*, now: datetime | None = None) -> int:
    """Return current unread in-app notification count (after expiring overdue approvals)."""
    current = now or utc_now()
    with get_connection() as conn:
        with _immediate_tx(conn):
            _expire_pending_approvals(conn, current)
            row = conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE is_read = 0"
            ).fetchone()
    return int(row[0]) if row is not None else 0


def mark_notification_read(notification_id: int) -> dict[str, Any]:
    """Mark one notification as read idempotently and return the updated record."""
    with get_connection() as conn:
        with _immediate_tx(conn):
            existing = conn.execute(
                "SELECT id FROM notifications WHERE id = ?",
                (notification_id,),
            ).fetchone()
            if existing is None:
                raise NotificationNotFoundError(
                    f"Notification {notification_id} was not found."
                )
            conn.execute(
                "UPDATE notifications SET is_read = 1 WHERE id = ? AND is_read = 0",
                (notification_id,),
            )
            row = conn.execute(
                """
                SELECT
                    n.*,
                    CASE WHEN a.id IS NOT NULL THEN 1 ELSE 0 END AS approval_exists
                FROM notifications AS n
                LEFT JOIN approval_requests AS a
                    ON n.related_approval_id = a.id
                WHERE n.id = ?
                """,
                (notification_id,),
            ).fetchone()
            assert row is not None
            return _format_notification_row(row)


def mark_all_notifications_read() -> dict[str, int]:
    """Mark all unread notifications as read and return updated count."""
    with get_connection() as conn:
        with _immediate_tx(conn):
            cur = conn.execute(
                "UPDATE notifications SET is_read = 1 WHERE is_read = 0"
            )
            return {"updated": int(cur.rowcount), "unread_count": 0}


def _format_user_row(row: sqlite3.Row) -> dict[str, Any]:
    """Serialize a user row without ever exposing password_hash."""
    return {
        "id": int(row["id"]),
        "username": str(row["username"]),
        "role": str(row["role"]),
        "is_active": bool(row["is_active"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
        "last_login_at": row["last_login_at"],
    }


def count_users() -> int:
    """Return total user accounts in SQLite."""
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) FROM users").fetchone()
    return int(row[0]) if row is not None else 0


def bootstrap_first_admin(
    *,
    username: str,
    password_hash: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Atomically create the initial ADMIN account only when the users table is empty."""
    current = now or utc_now()
    ts = to_iso(current)
    with get_connection() as conn:
        with _immediate_tx(conn):
            total = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
            if total > 0:
                raise BootstrapNotAllowedError(
                    "Initial admin bootstrap is disabled because users already exist."
                )
            cur = conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, is_active, created_at, updated_at, last_login_at
                )
                VALUES (?, ?, 'ADMIN', 1, ?, ?, NULL)
                """,
                (username, password_hash, ts, ts),
            )
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            assert row is not None
            return _format_user_row(row)


def create_user(
    *,
    username: str,
    password_hash: str,
    role: str = "ANALYST",
    is_active: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a new ADMIN or ANALYST user atomically without exposing password_hash."""
    if role not in USER_ROLES:
        raise UserValidationError(f"Unsupported role {role!r}. Must be ADMIN or ANALYST.")
    current = now or utc_now()
    ts = to_iso(current)
    with get_connection() as conn:
        with _immediate_tx(conn):
            existing = conn.execute(
                "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchone()
            if existing is not None:
                raise UserAlreadyExistsError(f"Username {username!r} already exists.")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO users (
                        username, password_hash, role, is_active, created_at, updated_at, last_login_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (username, password_hash, role, 1 if is_active else 0, ts, ts),
                )
            except sqlite3.IntegrityError as exc:
                raise UserAlreadyExistsError(
                    f"Username {username!r} already exists."
                ) from exc
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            assert row is not None
            return _format_user_row(row)


def get_user_for_login(username: str) -> dict[str, Any] | None:
    """Internal login lookup returning password_hash for Argon2 verification only."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    """Return sanitized public user record by ID or None."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _format_user_row(row) if row is not None else None


def list_users() -> list[dict[str, Any]]:
    """Return all users without password_hash ordered by ID ascending."""
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    return [_format_user_row(r) for r in rows]


def update_user(
    user_id: int,
    *,
    role: str | None = None,
    is_active: bool | None = None,
    password_hash: str | None = None,
    acting_user_id: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Update a user's role, active status, or password while protecting admin availability."""
    if role is not None and role not in USER_ROLES:
        raise UserValidationError(f"Unsupported role {role!r}. Must be ADMIN or ANALYST.")
    current = now or utc_now()
    ts = to_iso(current)

    with get_connection() as conn:
        with _immediate_tx(conn):
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if row is None:
                raise UserNotFoundError(f"User {user_id} was not found.")

            current_role = str(row["role"])
            current_active = bool(row["is_active"])
            next_role = role if role is not None else current_role
            next_active = is_active if is_active is not None else current_active

            if (
                acting_user_id is not None
                and acting_user_id == user_id
                and (next_role != "ADMIN" or not next_active)
            ):
                raise UserValidationError(
                    "Administrators cannot demote or deactivate their own active account."
                )

            if current_role == "ADMIN" and current_active and (
                next_role != "ADMIN" or not next_active
            ):
                other_admins = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM users WHERE role = 'ADMIN' AND is_active = 1 AND id != ?",
                        (user_id,),
                    ).fetchone()[0]
                )
                if other_admins == 0:
                    raise UserValidationError(
                        "Cannot demote or deactivate the last active ADMIN account."
                    )

            next_hash = password_hash if password_hash is not None else row["password_hash"]
            conn.execute(
                """
                UPDATE users
                SET role = ?, is_active = ?, password_hash = ?, updated_at = ?
                WHERE id = ?
                """,
                (next_role, 1 if next_active else 0, next_hash, ts, user_id),
            )

            # Invalidate existing sessions on role change, deactivation, or password reset.
            if (
                next_role != current_role
                or not next_active
                or password_hash is not None
            ):
                conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                    (ts, user_id),
                )

            updated = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            assert updated is not None
            return _format_user_row(updated)


def update_user_password_hash(
    user_id: int, password_hash: str, *, now: datetime | None = None
) -> None:
    """Re-persist an upgraded Argon2id hash after successful verification."""
    ts = to_iso(now or utc_now())
    with get_connection() as conn:
        with _immediate_tx(conn):
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (password_hash, ts, user_id),
            )


def create_session(
    *,
    user_id: int,
    token_hash: str,
    csrf_token: str,
    ttl_minutes: int,
    ip_address: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a persistent server-side session row and record user last_login_at."""
    current = now or utc_now()
    created_at = to_iso(current)
    expires_at = to_iso(current + timedelta(minutes=ttl_minutes))
    with get_connection() as conn:
        with _immediate_tx(conn):
            cur = conn.execute(
                """
                INSERT INTO sessions (
                    token_hash, csrf_token, user_id, created_at, expires_at,
                    last_seen_at, revoked_at, ip_address, user_agent
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    token_hash,
                    csrf_token,
                    user_id,
                    created_at,
                    expires_at,
                    created_at,
                    ip_address,
                    (user_agent or "")[:256] or None,
                ),
            )
            conn.execute(
                "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
                (created_at, created_at, user_id),
            )
            return {
                "session_id": int(cur.lastrowid),
                "user_id": user_id,
                "csrf_token": csrf_token,
                "created_at": created_at,
                "expires_at": expires_at,
            }


def get_valid_session_by_token_hash(
    token_hash: str, *, now: datetime | None = None
) -> dict[str, Any] | None:
    """Resolve an active, non-expired session joined with an active user, or None."""
    current = now or utc_now()
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT
                s.id AS session_id,
                s.csrf_token,
                s.user_id,
                s.expires_at,
                s.revoked_at,
                u.username,
                u.role,
                u.is_active
            FROM sessions AS s
            JOIN users AS u ON s.user_id = u.id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        if row["revoked_at"] is not None or not bool(row["is_active"]):
            return None
        if not is_not_expired(row["expires_at"], current):
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (to_iso(current), row["session_id"]),
            )
            return None
        return dict(row)


def revoke_session_by_id(session_id: int, *, now: datetime | None = None) -> bool:
    """Revoke one active server-side session immediately."""
    ts = to_iso(now or utc_now())
    with get_connection() as conn:
        with _immediate_tx(conn):
            cur = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (ts, session_id),
            )
            return cur.rowcount == 1


def revoke_user_sessions(user_id: int, *, now: datetime | None = None) -> int:
    """Revoke all active sessions belonging to a user."""
    ts = to_iso(now or utc_now())
    with get_connection() as conn:
        with _immediate_tx(conn):
            cur = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (ts, user_id),
            )
            return int(cur.rowcount)


def is_login_rate_limited(
    *,
    username: str,
    ip_address: str,
    max_attempts: int,
    window_seconds: int,
    now: datetime | None = None,
) -> tuple[bool, int]:
    """Return (limited, retry_after_seconds) using failed-attempt windows by user and IP."""
    current = now or utc_now()
    cutoff = to_iso(current - timedelta(seconds=window_seconds))
    ip_cap = max(max_attempts * 3, max_attempts)

    with get_connection() as conn:
        user_rows = conn.execute(
            """
            SELECT attempted_at FROM auth_login_attempts
            WHERE username = ? AND success = 0 AND attempted_at >= ?
            ORDER BY attempted_at ASC
            """,
            (username, cutoff),
        ).fetchall()
        ip_rows = conn.execute(
            """
            SELECT attempted_at FROM auth_login_attempts
            WHERE ip_address = ? AND success = 0 AND attempted_at >= ?
            ORDER BY attempted_at ASC
            """,
            (ip_address, cutoff),
        ).fetchall()

    retry_after = 0
    if len(user_rows) >= max_attempts:
        oldest = parse_iso(user_rows[-max_attempts]["attempted_at"])
        retry_after = max(
            retry_after,
            int((oldest + timedelta(seconds=window_seconds) - current).total_seconds()) + 1,
        )
    if len(ip_rows) >= ip_cap:
        oldest = parse_iso(ip_rows[-ip_cap]["attempted_at"])
        retry_after = max(
            retry_after,
            int((oldest + timedelta(seconds=window_seconds) - current).total_seconds()) + 1,
        )

    limited = len(user_rows) >= max_attempts or len(ip_rows) >= ip_cap
    return limited, max(1, retry_after) if limited else 0


def record_login_attempt(
    *,
    username: str,
    ip_address: str,
    success: bool,
    retain_seconds: int = 3600,
    now: datetime | None = None,
) -> None:
    """Persist login attempt for rate-limiting and prune aged attempt rows."""
    current = now or utc_now()
    ts = to_iso(current)
    prune_before = to_iso(current - timedelta(seconds=max(retain_seconds, 300)))
    with get_connection() as conn:
        with _immediate_tx(conn):
            conn.execute(
                """
                INSERT INTO auth_login_attempts (username, ip_address, attempted_at, success)
                VALUES (?, ?, ?, ?)
                """,
                (username, ip_address, ts, 1 if success else 0),
            )
            if success:
                # Clear prior failures for this specific username+IP upon valid login.
                conn.execute(
                    """
                    DELETE FROM auth_login_attempts
                    WHERE username = ? AND ip_address = ? AND success = 0
                    """,
                    (username, ip_address),
                )
            conn.execute(
                "DELETE FROM auth_login_attempts WHERE attempted_at < ?",
                (prune_before,),
            )


def _parse_approval_reference_id(reference_id: str | None) -> int | None:
    if not reference_id:
        return None
    if reference_id.startswith("approval:"):
        raw = reference_id.split(":", 1)[1].strip()
        if raw.isdigit():
            return int(raw)
    return None


def get_firewall_monitoring_state(
    *,
    firewall_adapter: fw.FirewallAdapter | None = None,
    history_limit: int = 100,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return adapter health, aggregate enforcement metrics, active rules, and execution audit history."""
    current = now or utc_now()
    adapter = firewall_adapter or fw.get_firewall_adapter()
    health_res = adapter.health_check(now=current)
    active_sqlite_blocks = get_active_blocks(now=current)
    sqlite_by_ip: dict[str, dict[str, Any]] = {}
    for b in active_sqlite_blocks:
        sqlite_by_ip.setdefault(str(b["ip"]), b)

    raw_rules = getattr(adapter, "active_blocks", {})
    mode_label = (
        "DRY RUN"
        if adapter.is_dry_run
        else "MOCK"
        if adapter.adapter_name == "mock"
        else adapter.adapter_name.upper()
    )

    active_rules: list[dict[str, Any]] = []
    if isinstance(raw_rules, dict):
        sorted_rules = sorted(
            raw_rules.values(),
            key=lambda r: str(r.get("blocked_at") or ""),
            reverse=True,
        )
        for rule in sorted_rules:
            ip = str(rule.get("ip") or "")
            ref_id = rule.get("reference_id")
            approval_id = _parse_approval_reference_id(
                str(ref_id) if ref_id is not None else None
            )
            if approval_id is None and ip in sqlite_by_ip:
                raw_aid = sqlite_by_ip[ip].get("approval_id")
                approval_id = int(raw_aid) if raw_aid is not None else None
            active_rules.append(
                {
                    "ip": ip,
                    "reason": str(rule.get("reason") or "Approved ThreatLens block"),
                    "approval_id": approval_id,
                    "duration_minutes": (
                        int(rule["duration_minutes"])
                        if rule.get("duration_minutes") is not None
                        else None
                    ),
                    "created_at": str(rule.get("blocked_at") or to_iso(current)),
                    "expires_at": (
                        str(rule["expires_at"])
                        if rule.get("expires_at") is not None
                        else None
                    ),
                    "reference_id": str(ref_id) if ref_id is not None else None,
                    "adapter_name": adapter.adapter_name,
                    "mode": mode_label,
                    "dry_run": adapter.is_dry_run,
                    "real_enforcement": adapter.is_real_enforcement,
                }
            )

    with get_connection() as conn:
        agg = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status = 'APPROVED' THEN 1 ELSE 0 END), 0) AS total_approved_requests,
                COALESCE(SUM(
                    CASE
                        WHEN status = 'APPROVED'
                             AND proposed_action = 'BLOCK'
                             AND execution_status = 'EXECUTED'
                             AND COALESCE(rollback_status, 'NONE') != 'ROLLED_BACK'
                        THEN 1 ELSE 0
                    END
                ), 0) AS successfully_simulated_blocks,
                COALESCE(SUM(
                    CASE WHEN status = 'APPROVED' AND execution_status = 'FAILED' THEN 1 ELSE 0 END
                ), 0) AS failed_executions,
                COALESCE(SUM(
                    CASE WHEN firewall_status = 'EXPIRED' THEN 1 ELSE 0 END
                ), 0) AS expired_rules,
                COALESCE(SUM(
                    CASE
                        WHEN COALESCE(rollback_status, '') = 'ROLLED_BACK'
                             OR firewall_status = 'ROLLED_BACK'
                        THEN 1 ELSE 0
                    END
                ), 0) AS rolled_back_rules
            FROM approval_requests
            """
        ).fetchone()

        history_rows = conn.execute(
            """
            SELECT
                h.id,
                h.approval_id,
                a.source_ip,
                a.proposed_action,
                a.origin,
                a.status AS approval_status,
                a.execution_status AS current_execution_status,
                a.firewall_status AS current_firewall_status,
                a.rollback_status,
                a.block_duration_minutes,
                h.event_type,
                h.execution_status,
                h.adapter_name,
                h.actor,
                h.actor_user_id,
                h.error_detail,
                h.rollback_info,
                h.note,
                h.created_at
            FROM approval_audit_history AS h
            INNER JOIN approval_requests AS a
                ON a.id = h.approval_id
            WHERE h.event_type IN (
                'EXECUTED',
                'EXECUTION_FAILED',
                'EXECUTION_SKIPPED',
                'ENFORCEMENT_ROLLED_BACK',
                'ENFORCEMENT_ROLLBACK_FAILED',
                'ENFORCEMENT_EXPIRED',
                'MANUAL_OVERRIDE',
                'MANUAL_OVERRIDE_UPDATED'
            )
            ORDER BY h.id DESC
            LIMIT ?
            """,
            (max(1, min(int(history_limit), 500)),),
        ).fetchall()

    execution_history = []
    for row in history_rows:
        item = dict(row)
        item["current_firewall_status"] = item.get("current_firewall_status") or "NOT_ENFORCED"
        item["execution_status"] = item.get("execution_status") or item.get("current_execution_status")
        execution_history.append(item)

    return {
        "health": {
            "healthy": health_res.healthy,
            "adapter_name": health_res.adapter_name,
            "mode": mode_label,
            "real_enforcement_enabled": health_res.real_enforcement_enabled,
            "os_enforcement_status": "DISABLED",
            "active_enforced_count": health_res.active_enforced_count,
            "sqlite_active_policy_blocks": len(active_sqlite_blocks),
            "message": health_res.message,
            "checked_at": health_res.checked_at,
        },
        "metrics": {
            "total_approved_requests": int(agg["total_approved_requests"]) if agg else 0,
            "successfully_simulated_blocks": int(agg["successfully_simulated_blocks"]) if agg else 0,
            "failed_executions": int(agg["failed_executions"]) if agg else 0,
            "expired_rules": int(agg["expired_rules"]) if agg else 0,
            "rolled_back_rules": int(agg["rolled_back_rules"]) if agg else 0,
            "active_simulated_rules": len(active_rules),
            "sqlite_active_policy_blocks": len(active_sqlite_blocks),
        },
        "active_rules": active_rules,
        "execution_history": execution_history,
    }
