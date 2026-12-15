"""Tests for Phase 3 ThreatLens In-App Notification System."""

from datetime import timedelta
from pathlib import Path
import sqlite3
import sys

from fastapi.testclient import TestClient
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend import db  # noqa: E402
from backend.main import app, get_model_path  # noqa: E402
from tests.auth_helpers import ensure_user_and_login  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a TestClient backed by a fresh temporary SQLite database."""
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    temp_db = tmp_path / "notifications_test.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))
    with TestClient(app) as test_client:
        ensure_user_and_login(test_client)
        yield test_client


def _seed_alert(src_ip: str = "203.0.113.10", attack_type: str = "DoS") -> int:
    ts = db.to_iso(db.utc_now())
    flow_id = db.record_flow(
        ts=ts,
        src_ip=src_ip,
        dst_ip="10.0.0.5",
        protocol_type="tcp",
        service="http",
        label=attack_type,
        confidence=0.92,
        action="flagged",
        latency_ms=3.5,
    )
    return db.record_alert(
        flow_id=flow_id,
        ts=ts,
        src_ip=src_ip,
        attack_type=attack_type,
        confidence=0.92,
        severity="high",
    )


def test_notifications_generated_for_all_approval_lifecycle_events(
    client: TestClient,
) -> None:
    alert_a = _seed_alert("203.0.113.11")
    alert_b = _seed_alert("203.0.113.12")
    alert_c = _seed_alert("203.0.113.13")

    # Initially empty
    init_list = client.get("/notifications")
    assert init_list.status_code == 200
    assert init_list.json() == {"total": 0, "unread_count": 0, "notifications": []}
    assert client.get("/notifications/unread-count").json() == {"unread_count": 0}

    # 1) Create -> APPROVAL_CREATED
    a1 = client.post(
        "/approvals", json={"alert_id": alert_a, "proposed_action": "BLOCK"}
    ).json()
    assert client.get("/notifications/unread-count").json() == {"unread_count": 1}

    # 2) Approve -> APPROVAL_APPROVED
    client.post(f"/approvals/{a1['id']}/approve", json={"reviewer_note": "Confirmed"})
    assert client.get("/notifications/unread-count").json() == {"unread_count": 2}

    # 3) Create + Reject -> APPROVAL_CREATED + APPROVAL_REJECTED
    a2 = client.post(
        "/approvals", json={"alert_id": alert_b, "proposed_action": "INVESTIGATE"}
    ).json()
    client.post(f"/approvals/{a2['id']}/reject", json={"reviewer_note": "Benign test"})
    assert client.get("/notifications/unread-count").json() == {"unread_count": 4}

    # 4) Overdue expiry -> APPROVAL_EXPIRED (swept on notification polling cleanly!)
    past = db.utc_now() - timedelta(minutes=20)
    a3 = db.create_approval_request(
        alert_id=alert_c,
        proposed_action="BLOCK",
        expires_in_minutes=5,
        now=past,
    )
    assert client.get("/notifications/unread-count").json() == {"unread_count": 6}

    res = client.get("/notifications").json()
    assert res["total"] == 6
    assert res["unread_count"] == 6
    types_newest_first = [n["notification_type"] for n in res["notifications"]]
    assert types_newest_first == [
        "APPROVAL_EXPIRED",
        "APPROVAL_CREATED",
        "APPROVAL_REJECTED",
        "APPROVAL_CREATED",
        "APPROVAL_APPROVED",
        "APPROVAL_CREATED",
    ]
    assert all(n["approval_exists"] is True for n in res["notifications"])
    assert res["notifications"][0]["related_approval_id"] == a3["id"]
    # Existing approval audit history remains intact
    assert [e["new_status"] for e in client.get(f"/approvals/{a3['id']}").json()["audit_history"]] == [
        "PENDING",
        "EXPIRED",
    ]


def test_duplicate_prevention_on_repeated_expiry_sweeps_and_retries(
    client: TestClient,
) -> None:
    alert_id = _seed_alert("203.0.113.22")
    created = db.create_approval_request(
        alert_id=alert_id,
        proposed_action="BLOCK",
        expires_in_minutes=1,
        now=db.utc_now() - timedelta(minutes=10),
    )
    approval_id = created["id"]

    # Repeated sweeps via multiple endpoints must only create ONE APPROVAL_EXPIRED notification
    assert client.get("/notifications/unread-count").json() == {"unread_count": 2}
    assert client.get("/approvals").status_code == 200
    assert client.post(f"/approvals/{approval_id}/approve").status_code == 409
    assert client.get("/notifications/unread-count").json() == {"unread_count": 2}

    rows = client.get("/notifications").json()["notifications"]
    expired_notifs = [
        n
        for n in rows
        if n["related_approval_id"] == approval_id
        and n["notification_type"] == "APPROVAL_EXPIRED"
    ]
    assert len(expired_notifs) == 1

    # Partial unique index directly blocks duplicate notification rows even on raw SQL retry
    with db.get_connection() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO notifications (
                    notification_type, title, message, related_approval_id, is_read, created_at
                )
                VALUES ('APPROVAL_EXPIRED', 'dup', 'dup', ?, 0, '2026-12-15T00:00:00Z')
                """,
                (approval_id,),
            )


def test_read_single_read_all_and_error_handling(client: TestClient) -> None:
    alert_id = _seed_alert("203.0.113.33")
    req = client.post(
        "/approvals", json={"alert_id": alert_id, "proposed_action": "BLOCK"}
    ).json()
    client.post(f"/approvals/{req['id']}/approve")

    items = client.get("/notifications").json()["notifications"]
    assert len(items) == 2
    newest_id = items[0]["id"]
    older_id = items[1]["id"]

    # Mark one read
    marked = client.post(f"/notifications/{newest_id}/read")
    assert marked.status_code == 200
    assert marked.json()["is_read"] is True
    assert client.get("/notifications/unread-count").json() == {"unread_count": 1}

    # Idempotent repeat read stays 200 without altering count
    assert client.post(f"/notifications/{newest_id}/read").status_code == 200
    assert client.get("/notifications/unread-count").json() == {"unread_count": 1}

    # unread_only=true filter returns only older unread item
    unread_only = client.get("/notifications?unread_only=true").json()
    assert unread_only["unread_count"] == 1
    assert [n["id"] for n in unread_only["notifications"]] == [older_id]

    # Mark all read
    read_all = client.post("/notifications/read-all")
    assert read_all.status_code == 200
    assert read_all.json() == {"updated": 1, "unread_count": 0}
    assert client.get("/notifications/unread-count").json() == {"unread_count": 0}

    # Missing & invalid notification IDs
    assert client.post("/notifications/999999/read").status_code == 404
    assert client.post("/notifications/0/read").status_code == 422


def test_missing_deleted_related_approval_handled_safely(client: TestClient) -> None:
    alert_id = _seed_alert("203.0.113.44")
    req = client.post(
        "/approvals", json={"alert_id": alert_id, "proposed_action": "INVESTIGATE"}
    ).json()
    approval_id = req["id"]

    # Simulate deleted approval record
    with db.get_connection() as conn:
        conn.execute("DELETE FROM approval_requests WHERE id = ?", (approval_id,))

    listed = client.get("/notifications")
    assert listed.status_code == 200
    notifs = listed.json()["notifications"]
    assert len(notifs) == 1
    assert notifs[0]["related_approval_id"] == approval_id
    assert notifs[0]["approval_exists"] is False
    assert client.post(f"/notifications/{notifs[0]['id']}/read").status_code == 200


def test_notifications_backward_compatible_migration_and_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    legacy_db = tmp_path / "legacy_pre_notifications.db"
    with sqlite3.connect(str(legacy_db)) as conn:
        conn.executescript(
            """
            CREATE TABLE flows (
                id INTEGER PRIMARY KEY, ts TEXT, src_ip TEXT, dst_ip TEXT,
                protocol_type TEXT, service TEXT, label TEXT, confidence REAL,
                action TEXT, latency_ms REAL
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY, flow_id INTEGER, ts TEXT, src_ip TEXT,
                attack_type TEXT, confidence REAL, severity TEXT, status TEXT DEFAULT 'new'
            );
            CREATE TABLE approval_requests (
                id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL, source_ip TEXT NOT NULL,
                proposed_action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
                requested_at TEXT NOT NULL, reviewed_at TEXT, reviewed_by TEXT,
                reviewer_note TEXT, expires_at TEXT
            );
            INSERT INTO alerts (id, flow_id, ts, src_ip, attack_type, confidence, severity, status)
            VALUES (5, 1, '2026-12-01T00:00:00Z', '198.51.100.88', 'Probe', 0.89, 'medium', 'new');
            """
        )

    monkeypatch.setenv("DB_PATH", str(legacy_db))
    with TestClient(app) as client_one:
        ensure_user_and_login(client_one)
        created = client_one.post(
            "/approvals", json={"alert_id": 5, "proposed_action": "BLOCK"}
        )
        assert created.status_code == 201
        res = client_one.get("/notifications").json()
        assert res["unread_count"] == 1
        notif_id = res["notifications"][0]["id"]
        client_one.post(f"/notifications/{notif_id}/read")

    # Restart simulation preserves notification & read state
    with TestClient(app) as client_two:
        ensure_user_and_login(client_two)
        res2 = client_two.get("/notifications").json()
        assert res2["total"] == 1
        assert res2["unread_count"] == 0
        assert res2["notifications"][0]["is_read"] is True
