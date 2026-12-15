"""Tests for Phase 1 Human-in-the-Loop Security Response approval queue & audit history."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import json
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

SAMPLE_RECORDS_PATH = ROOT_DIR / "tests" / "sample_records.json"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a TestClient backed by a fresh temporary SQLite database."""
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    temp_db = tmp_path / "approvals_test.db"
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
        confidence=0.91,
        action="flagged",
        latency_ms=4.2,
        anomaly_score=0.12,
        is_anomalous=False,
        detection_status="Detected Attack",
        detection_source="random_forest",
        detection_reason="High-confidence RF alert",
    )
    return db.record_alert(
        flow_id=flow_id,
        ts=ts,
        src_ip=src_ip,
        attack_type=attack_type,
        confidence=0.91,
        severity="high",
        anomaly_score=0.12,
        is_anomalous=False,
        detection_status="Detected Attack",
        detection_source="random_forest",
        detection_reason="High-confidence RF alert",
    )


def test_approval_creation_retrieval_and_validation(client: TestClient) -> None:
    alert_id = _seed_alert("203.0.113.10")
    ipv6_alert_id = _seed_alert("2001:db8::42", attack_type="Probe")

    # Missing alert -> 404
    missing_resp = client.post(
        "/approvals",
        json={"alert_id": 999999, "proposed_action": "BLOCK"},
    )
    assert missing_resp.status_code == 404

    # Invalid IP -> 422 (and sanitized error without echoing input)
    bad_ip_resp = client.post(
        "/approvals",
        json={"alert_id": alert_id, "source_ip": "not-an-ip", "proposed_action": "BLOCK"},
    )
    assert bad_ip_resp.status_code == 422
    assert "not-an-ip" not in bad_ip_resp.text

    # Invalid proposed_action -> 422
    bad_action_resp = client.post(
        "/approvals",
        json={"alert_id": alert_id, "proposed_action": "FIREWALL_DROP"},
    )
    assert bad_action_resp.status_code == 422

    # Mismatched source_ip vs alert's src_ip -> 422
    mismatch_resp = client.post(
        "/approvals",
        json={"alert_id": alert_id, "source_ip": "198.51.100.99", "proposed_action": "BLOCK"},
    )
    assert mismatch_resp.status_code == 422

    # Valid creation (explicit source_ip + expiry + note)
    created = client.post(
        "/approvals",
        json={
            "alert_id": alert_id,
            "source_ip": "203.0.113.10",
            "proposed_action": "BLOCK",
            "expires_in_minutes": 30,
            "note": "Repeated DoS SYN burst",
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert body["alert_id"] == alert_id
    assert body["source_ip"] == "203.0.113.10"
    assert body["proposed_action"] == "BLOCK"
    assert body["status"] == "PENDING"
    assert body["expires_at"] is not None
    assert len(body["audit_history"]) == 1
    assert body["audit_history"][0]["event_type"] == "CREATED"
    assert body["audit_history"][0]["previous_status"] is None
    assert body["audit_history"][0]["new_status"] == "PENDING"

    # Valid IPv6 creation omitting source_ip (resolved & normalized from alert)
    created_v6 = client.post(
        "/approvals",
        json={"alert_id": ipv6_alert_id, "proposed_action": "INVESTIGATE"},
    )
    assert created_v6.status_code == 201
    assert created_v6.json()["source_ip"] == "2001:db8::42"

    # GET /approvals & GET /approvals/{id}
    listing = client.get("/approvals")
    assert listing.status_code == 200
    lbody = listing.json()
    assert lbody["total"] == 2
    assert lbody["pending_count"] == 2
    assert len(lbody["approvals"]) == 2

    detail = client.get(f"/approvals/{body['id']}")
    assert detail.status_code == 200
    assert detail.json()["id"] == body["id"]
    assert client.get("/approvals/999999").status_code == 404


def test_approve_reject_safety_and_spoofed_reviewer_rejection(client: TestClient) -> None:
    alert_a = _seed_alert("203.0.113.20")
    alert_b = _seed_alert("203.0.113.21")

    req_a = client.post(
        "/approvals", json={"alert_id": alert_a, "proposed_action": "BLOCK"}
    ).json()
    req_b = client.post(
        "/approvals", json={"alert_id": alert_b, "proposed_action": "INVESTIGATE"}
    ).json()

    # Client cannot supply spoofed reviewed_by field
    spoof = client.post(
        f"/approvals/{req_a['id']}/approve",
        json={"reviewed_by": "spoofed_superadmin", "reviewer_note": "hi"},
    )
    assert spoof.status_code == 422

    # Approve req_a (executes BLOCK atomically in SQLite blocklist while keeping alert status untouched)
    approved = client.post(
        f"/approvals/{req_a['id']}/approve",
        json={"reviewer_note": "Verified malicious flood"},
    )
    assert approved.status_code == 200
    abody = approved.json()
    assert abody["status"] == "APPROVED"
    assert abody["execution_status"] == "EXECUTED"
    assert abody["executed_block_id"] is not None
    assert abody["reviewed_by"] == "admin"
    assert abody["reviewed_at"] is not None
    assert abody["reviewer_note"] == "Verified malicious flood"
    assert [e["event_type"] for e in abody["audit_history"]] == [
        "CREATED",
        "APPROVED",
        "EXECUTED",
    ]
    assert abody["audit_history"][1]["previous_status"] == "PENDING"
    assert abody["audit_history"][1]["actor"] == "admin"

    # Approval executed the SQLite blocklist rule without mutating ip_policies or alert status
    active_blocks = client.get("/blocklist").json()
    assert len(active_blocks) == 1
    assert active_blocks[0]["ip"] == "203.0.113.20"
    assert db.get_alert_by_id(alert_a)["status"] == "new"

    # Reject req_b with empty body -> must not block
    rejected = client.post(f"/approvals/{req_b['id']}/reject")
    assert rejected.status_code == 200
    rbody = rejected.json()
    assert rbody["status"] == "REJECTED"
    assert rbody["execution_status"] == "SKIPPED"
    assert rbody["reviewed_by"] == "admin"
    assert [e["new_status"] for e in rbody["audit_history"]] == ["PENDING", "REJECTED"]

    # List counts & filtering work across historical statuses
    all_resp = client.get("/approvals").json()
    assert all_resp["total"] == 2
    assert all_resp["pending_count"] == 0
    assert all_resp["approved_count"] == 1
    assert all_resp["rejected_count"] == 1
    assert len(client.get("/approvals?status=APPROVED").json()["approvals"]) == 1
    assert len(client.get("/approvals?status=REJECTED").json()["approvals"]) == 1


def test_duplicate_pending_and_invalid_transitions(client: TestClient) -> None:
    alert_id = _seed_alert("203.0.113.30")

    r1 = client.post("/approvals", json={"alert_id": alert_id, "proposed_action": "BLOCK"})
    assert r1.status_code == 201
    id1 = r1.json()["id"]

    # Repeated submission for same IP + same action is idempotent (returns existing PENDING id=id1 cleanly)
    dup = client.post("/approvals", json={"alert_id": alert_id, "proposed_action": "BLOCK"})
    assert dup.status_code == 200
    assert dup.json()["id"] == id1
    assert dup.json()["status"] == "PENDING"
    assert dup.json()["already_exists"] is True
    assert client.get("/approvals").json()["pending_count"] == 1

    # Different proposed_action on same alert IS allowed
    diff = client.post("/approvals", json={"alert_id": alert_id, "proposed_action": "INVESTIGATE"})
    assert diff.status_code == 201

    # Approve id1 -> cannot approve or reject id1 again
    assert client.post(f"/approvals/{id1}/approve").status_code == 200
    assert client.post(f"/approvals/{id1}/approve").status_code == 409
    assert client.post(f"/approvals/{id1}/reject").status_code == 409

    # Audit trail must NOT grow after failed transitions (CREATED + APPROVED + EXECUTED)
    assert len(client.get(f"/approvals/{id1}").json()["audit_history"]) == 3

    # After id1 is no longer PENDING, a new BLOCK request for the same alert CAN be created
    r_new = client.post("/approvals", json={"alert_id": alert_id, "proposed_action": "BLOCK"})
    assert r_new.status_code == 201
    assert r_new.json()["id"] != id1


def test_expired_requests_lifecycle(client: TestClient) -> None:
    alert_id = _seed_alert("203.0.113.40")
    t0 = db.utc_now()
    created = db.create_approval_request(
        alert_id=alert_id,
        proposed_action="BLOCK",
        expires_in_minutes=5,
        now=t0 - timedelta(minutes=10),
    )
    approval_id = created["id"]
    assert created["status"] == "PENDING"

    # Attempting to approve an expired request transitions it to EXPIRED and returns 409
    resp = client.post(f"/approvals/{approval_id}/approve")
    assert resp.status_code == 409

    detail = client.get(f"/approvals/{approval_id}").json()
    assert detail["status"] == "EXPIRED"
    assert [e["new_status"] for e in detail["audit_history"]] == ["PENDING", "EXPIRED"]
    assert detail["audit_history"][1]["previous_status"] == "PENDING"
    assert detail["audit_history"][1]["actor"] == "system"

    # Rejecting an EXPIRED request also fails with 409 without duplicating EXPIRED audit rows
    assert client.post(f"/approvals/{approval_id}/reject").status_code == 409
    assert len(client.get(f"/approvals/{approval_id}").json()["audit_history"]) == 2

    # Once EXPIRED, creating a new PENDING request for the same alert+action succeeds
    recreated = client.post(
        "/approvals",
        json={"alert_id": alert_id, "proposed_action": "BLOCK", "expires_in_minutes": 15},
    )
    assert recreated.status_code == 201


def test_concurrent_review_attempts_are_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "concurrent_approvals.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()
    alert_id = _seed_alert("203.0.113.50")
    created = db.create_approval_request(alert_id=alert_id, proposed_action="BLOCK")
    approval_id = created["id"]

    def _worker(decision: str) -> str:
        try:
            db.review_approval_request(
                approval_id,
                decision=decision,
                reviewer_note=f"worker-{decision}",
                reviewed_by="admin",
            )
            return "WINNER"
        except db.ApprovalConflictError:
            return "CONFLICT"

    decisions = ["APPROVED", "REJECTED"] * 4
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_worker, decisions))

    assert outcomes.count("WINNER") == 1
    assert outcomes.count("CONFLICT") == 7

    detail = db.get_approval_request_detail(approval_id)
    assert detail["status"] in {"APPROVED", "REJECTED"}
    expected_len = 3 if detail["status"] == "APPROVED" else 2
    assert len(detail["audit_history"]) == expected_len


def test_audit_history_append_only_triggers(client: TestClient) -> None:
    alert_id = _seed_alert("203.0.113.60")
    req = client.post("/approvals", json={"alert_id": alert_id, "proposed_action": "BLOCK"}).json()
    client.post(f"/approvals/{req['id']}/approve", json={"reviewer_note": "Locked audit"})

    with db.get_connection() as conn:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute(
                "UPDATE approval_audit_history SET actor = 'tampered' WHERE approval_id = ?",
                (req["id"],),
            )
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute(
                "DELETE FROM approval_audit_history WHERE approval_id = ?",
                (req["id"],),
            )

    detail = client.get(f"/approvals/{req['id']}").json()
    assert len(detail["audit_history"]) == 3
    assert detail["audit_history"][1]["actor"] == "admin"


def test_legacy_database_migration_and_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    legacy_db = tmp_path / "legacy_netguard.db"
    # Build a legacy SQLite schema predating approval_requests & approval_audit_history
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
            CREATE TABLE blocklist (
                id INTEGER PRIMARY KEY, ip TEXT, reason TEXT, blocked_at TEXT,
                expires_at TEXT, blocked_by TEXT, active INTEGER DEFAULT 1
            );
            INSERT INTO flows (id, ts, src_ip, dst_ip, protocol_type, service, label, confidence, action, latency_ms)
            VALUES (1, '2026-12-01T00:00:00Z', '198.51.100.77', '10.0.0.1', 'tcp', 'http', 'DoS', 0.92, 'flagged', 5.0);
            INSERT INTO alerts (id, flow_id, ts, src_ip, attack_type, confidence, severity, status)
            VALUES (10, 1, '2026-12-01T00:00:00Z', '198.51.100.77', 'DoS', 0.92, 'high', 'new');
            """
        )

    monkeypatch.setenv("DB_PATH", str(legacy_db))
    with TestClient(app) as client_one:
        ensure_user_and_login(client_one)
        # Existing alert preserved after migration
        existing_alerts = client_one.get("/alerts").json()
        assert len(existing_alerts) == 1
        assert existing_alerts[0]["id"] == 10

        created = client_one.post(
            "/approvals",
            json={"alert_id": 10, "proposed_action": "BLOCK", "note": "Migrated alert"},
        )
        assert created.status_code == 201
        approval_id = created.json()["id"]
        assert client_one.post(f"/approvals/{approval_id}/approve").status_code == 200

    # New TestClient lifecycle simulates restart against same SQLite file
    with TestClient(app) as client_two:
        ensure_user_and_login(client_two)
        persisted = client_two.get(f"/approvals/{approval_id}")
        assert persisted.status_code == 200
        pbody = persisted.json()
        assert pbody["status"] == "APPROVED"
        assert pbody["execution_status"] == "EXECUTED"
        assert len(pbody["audit_history"]) == 3
