"""Phase 5 tests for the redesigned Human-in-the-Loop (HITL) approval workflow."""

from __future__ import annotations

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

from backend import auth, db  # noqa: E402
from backend.main import app, get_model_path  # noqa: E402
from tests.auth_helpers import ensure_user_and_login  # noqa: E402

SAMPLE_RECORDS_PATH = ROOT_DIR / "tests" / "sample_records.json"


@pytest.fixture()
def samples() -> dict:
    return json.loads(SAMPLE_RECORDS_PATH.read_text(encoding="utf-8"))


@pytest.fixture()
def admin_and_analyst_clients(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    temp_db = tmp_path / "hitl_workflow.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))

    with TestClient(app) as admin_client:
        admin_user = ensure_user_and_login(
            admin_client,
            username="secadmin",
            password="AdminStrongPass#2026",
            role="ADMIN",
        )
        with TestClient(app) as analyst_client:
            analyst_user = ensure_user_and_login(
                analyst_client,
                username="soc_analyst",
                password="AnalystStrongPass#2026",
                role="ANALYST",
            )
            yield admin_client, analyst_client, admin_user, analyst_user


def test_ml_block_creates_pending_approval_without_blocking_and_deduplicates(
    admin_and_analyst_clients, samples: dict
) -> None:
    """ML BLOCK predictions create one PENDING proposal per IP and never block before approval."""
    admin_client, _, _, _ = admin_and_analyst_clients

    dos1 = admin_client.post("/predict", json=samples["dos"])
    assert dos1.status_code == 200
    b1 = dos1.json()
    assert b1["action"] == "blocked"  # ML telemetry preserved
    assert b1["predicted_class"] == "DoS"
    assert b1["confidence"] >= 0.95
    assert b1["approval_request_id"] is not None
    assert b1["approval_status"] == "PENDING"

    # Blocklist must still be empty until human approval
    assert admin_client.get("/blocklist").json() == []

    # Second DoS flow from same IP reuses existing PENDING request without duplicating
    dos2 = admin_client.post("/predict", json=samples["dos"])
    assert dos2.status_code == 200
    b2 = dos2.json()
    assert b2["action"] == "blocked"
    assert b2["approval_request_id"] == b1["approval_request_id"]

    approvals = admin_client.get("/approvals").json()
    assert approvals["total"] == 1
    assert approvals["pending_count"] == 1
    item = approvals["approvals"][0]
    assert item["origin"] == "ML"
    assert item["is_manual_override"] is False
    assert item["source_ip"] == samples["dos"]["src_ip"]
    assert item["attack_classification"] == "DoS"
    assert item["confidence"] >= 0.95
    assert item["detection_source"] in {"Random Forest", "Both"}
    assert item["severity"] == "high"
    assert item["proposed_action"] == "BLOCK"
    assert item["execution_status"] == "NOT_EXECUTED"

    # Notification created exactly once despite multiple flows
    notifs = admin_client.get("/notifications").json()
    assert notifs["total"] == 1
    assert notifs["notifications"][0]["notification_type"] == "APPROVAL_CREATED"


def test_ml_flag_anomaly_never_creates_block_proposal(
    admin_and_analyst_clients, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Autoencoder-only flagged anomalies log/alert without creating BLOCK approval proposals."""
    admin_client, _, _, _ = admin_and_analyst_clients
    monkeypatch.setattr(
        "backend.main.score_autoencoder",
        lambda bundle, df: (0.88, True),
    )

    resp = admin_client.post("/predict", json=samples["normal"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["action"] == "flagged"
    assert body["detection_source"] == "Autoencoder"
    assert body["approval_request_id"] is None

    assert len(admin_client.get("/alerts").json()) == 1
    assert admin_client.get("/approvals").json()["total"] == 0
    assert admin_client.get("/blocklist").json() == []


def test_approve_executes_once_reject_never_blocks_and_expiry_skipped(
    admin_and_analyst_clients, samples: dict
) -> None:
    """Verify approve -> exact-once block, reject -> no block, expired -> no block + notifications."""
    admin_client, analyst_client, _, analyst_user = admin_and_analyst_clients

    # 1. ML proposal approved by ANALYST -> applies blocklist entry once
    p1 = admin_client.post("/predict", json=samples["dos"]).json()
    aid1 = p1["approval_request_id"]
    approved = analyst_client.post(
        f"/approvals/{aid1}/approve",
        json={"reviewer_note": "Approved flood block"},
    )
    assert approved.status_code == 200
    ap_body = approved.json()
    assert ap_body["status"] == "APPROVED"
    assert ap_body["execution_status"] == "EXECUTED"
    assert ap_body["executed_block_id"] is not None
    assert ap_body["reviewed_by"] == "soc_analyst"
    assert ap_body["reviewed_by_user_id"] == analyst_user["id"]
    assert [e["event_type"] for e in ap_body["audit_history"]] == [
        "CREATED",
        "APPROVED",
        "EXECUTED",
    ]
    assert len(admin_client.get("/blocklist").json()) == 1
    # Subsequent traffic from approved blocked IP now drops pre-ML
    assert admin_client.post("/predict", json=samples["dos"]).json()["action"] == "dropped_blocked_ip"
    # Second approve rejected atomically -> 409
    assert analyst_client.post(f"/approvals/{aid1}/approve").status_code == 409

    # 2. ML proposal on a second IP rejected -> never blocks
    dos2 = json.loads(json.dumps(samples["dos"]))
    dos2["src_ip"] = "203.0.113.202"
    p2 = admin_client.post("/predict", json=dos2).json()
    aid2 = p2["approval_request_id"]
    rejected = analyst_client.post(
        f"/approvals/{aid2}/reject",
        json={"reviewer_note": "False positive test burst"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "REJECTED"
    assert rejected.json()["execution_status"] == "SKIPPED"
    assert all(b["ip"] != "203.0.113.202" for b in admin_client.get("/blocklist").json())

    # 3. Expired proposal -> EXPIRED, 409 on approve, never blocks
    dos3 = json.loads(json.dumps(samples["dos"]))
    dos3["src_ip"] = "203.0.113.203"
    p3 = admin_client.post("/predict", json=dos3).json()
    aid3 = p3["approval_request_id"]
    past_iso = db.to_iso(db.utc_now() - timedelta(minutes=10))
    with db.get_connection() as conn:
        conn.execute(
            "UPDATE approval_requests SET expires_at = ? WHERE id = ?",
            (past_iso, aid3),
        )
    expired_attempt = analyst_client.post(f"/approvals/{aid3}/approve")
    assert expired_attempt.status_code == 409
    exp_detail = analyst_client.get(f"/approvals/{aid3}").json()
    assert exp_detail["status"] == "EXPIRED"
    assert exp_detail["execution_status"] == "SKIPPED"
    assert all(b["ip"] != "203.0.113.203" for b in admin_client.get("/blocklist").json())

    notif_types = {n["notification_type"] for n in analyst_client.get("/notifications").json()["notifications"]}
    assert notif_types == {
        "APPROVAL_CREATED",
        "APPROVAL_APPROVED",
        "APPROVAL_REJECTED",
        "APPROVAL_EXPIRED",
    }


def test_execution_failure_records_audit_without_partial_block(
    admin_and_analyst_clients, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If block execution raises mid-approval, savepoint rolls back blocklist and logs FAILED."""
    admin_client, _, _, _ = admin_and_analyst_clients
    pred = admin_client.post("/predict", json=samples["dos"]).json()
    aid = pred["approval_request_id"]

    def failing_block(*args, **kwargs):
        raise RuntimeError("Simulated SQLite enforcement write failure")

    monkeypatch.setattr(db, "_apply_block_in_tx", failing_block)
    res = admin_client.post(f"/approvals/{aid}/approve")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "APPROVED"
    assert body["execution_status"] == "FAILED"
    assert "Simulated SQLite enforcement write failure" in (body["execution_error"] or "")
    assert [e["event_type"] for e in body["audit_history"]] == [
        "CREATED",
        "APPROVED",
        "EXECUTION_FAILED",
    ]
    assert admin_client.get("/blocklist").json() == []


def test_concurrent_approval_cannot_duplicate_block_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent approve workers result in exactly 1 approval execution and 1 blocklist row."""
    db_file = tmp_path / "concurrent_exec.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()
    ts = db.to_iso(db.utc_now())
    fid = db.record_flow(
        ts=ts, src_ip="203.0.113.250", dst_ip="10.0.1.10",
        protocol_type="tcp", service="http", label="DoS",
        confidence=0.99, action="blocked", latency_ms=2.0,
    )
    aid = db.record_alert(
        flow_id=fid, ts=ts, src_ip="203.0.113.250",
        attack_type="DoS", confidence=0.99, severity="high",
    )
    proposal, _ = db.create_or_get_ml_block_approval(
        alert_id=aid, flow_id=fid, source_ip="203.0.113.250",
        attack_classification="DoS", confidence=0.99, anomaly_score=0.5,
        detection_source="Both", severity="high", reason="Flood burst",
    )
    approval_id = proposal["id"]

    def _approve_worker(idx: int) -> str:
        try:
            db.review_approval_request(
                approval_id,
                decision="APPROVED",
                reviewed_by=f"operator_{idx}",
                reviewed_by_user_id=idx + 1,
            )
            return "WINNER"
        except db.ApprovalConflictError:
            return "CONFLICT"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_approve_worker, range(8)))

    assert results.count("WINNER") == 1
    assert results.count("CONFLICT") == 7
    blocks = db.get_active_blocks()
    assert len(blocks) == 1
    assert blocks[0]["ip"] == "203.0.113.250"


def test_manual_emergency_block_rbac_and_override_audit(
    admin_and_analyst_clients,
) -> None:
    """ADMIN direct blocks execute immediately with override audit; ANALYST is blocked (403)."""
    admin_client, analyst_client, admin_user, _ = admin_and_analyst_clients

    # Analyst cannot execute direct emergency blocks
    assert (
        analyst_client.post(
            "/blocklist",
            json={"ip": "198.51.100.55", "reason": "Unauthorized direct block", "minutes": 15},
        ).status_code
        == 403
    )
    assert (
        analyst_client.post(
            "/traffic-controls",
            json={"ip": "198.51.100.55", "policy_type": "block", "reason": "Denied", "minutes": 15},
        ).status_code
        == 403
    )

    # Admin direct block applies immediately AND writes ADMIN override record
    direct = admin_client.post(
        "/blocklist",
        json={"ip": "198.51.100.55", "reason": "Emergency containment", "minutes": 30},
    )
    assert direct.status_code == 200
    block = direct.json()["block"]
    assert block["blocked_by"] == "admin"
    assert block["approval_id"] is not None

    approvals = admin_client.get("/approvals?origin=ADMIN").json()["approvals"]
    assert len(approvals) == 1
    rec = approvals[0]
    assert rec["is_manual_override"] is True
    assert rec["origin"] == "ADMIN"
    assert rec["status"] == "APPROVED"
    assert rec["execution_status"] == "EXECUTED"
    assert rec["executed_block_id"] == block["id"]
    assert rec["reviewed_by"] == admin_user["username"]
    assert rec["reviewed_by_user_id"] == admin_user["id"]

    detail = admin_client.get(f"/approvals/{rec['id']}").json()
    assert detail["audit_history"][0]["event_type"] == "MANUAL_OVERRIDE"
    assert detail["audit_history"][0]["actor"] == admin_user["username"]
    assert detail["audit_history"][0]["actor_user_id"] == admin_user["id"]

    # Traffic Controls emergency update updates override audit cleanly
    tc = admin_client.post(
        "/traffic-controls",
        json={"ip": "198.51.100.55", "policy_type": "block", "reason": "Escalated permanent", "minutes": None},
    )
    assert tc.status_code == 200
    detail2 = admin_client.get(f"/approvals/{rec['id']}").json()
    assert [e["event_type"] for e in detail2["audit_history"]] == [
        "MANUAL_OVERRIDE",
        "MANUAL_OVERRIDE_UPDATED",
    ]


def test_active_blocklist_backfill_is_idempotent_and_never_reexecutes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Legacy active blocklist entries backfill cleanly once with origin preserved and zero re-blocks."""
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    legacy_db = tmp_path / "legacy_active_blocks.db"
    future_iso = db.to_iso(db.utc_now() + timedelta(hours=2))
    created_auto = db.to_iso(db.utc_now() - timedelta(minutes=10))
    created_admin = db.to_iso(db.utc_now() - timedelta(minutes=5))

    with sqlite3.connect(str(legacy_db)) as conn:
        conn.executescript(
            f"""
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
            INSERT INTO flows VALUES (1, '{created_auto}', '203.0.113.80', '10.0.1.10', 'tcp', 'http', 'DoS', 0.99, 'blocked', 3.0);
            INSERT INTO alerts VALUES (1, 1, '{created_auto}', '203.0.113.80', 'DoS', 0.99, 'high', 'new');
            INSERT INTO blocklist (id, ip, reason, blocked_at, expires_at, blocked_by, active) VALUES
                (10, '203.0.113.80', 'Auto-blocked DoS (99.00%)', '{created_auto}', '{future_iso}', 'auto', 1),
                (11, '198.51.100.90', 'Legacy emergency permanent block', '{created_admin}', NULL, 'admin', 1),
                (12, '192.0.2.50', 'Old unblocked IP', '{created_auto}', '{future_iso}', 'auto', 0);
            """
        )

    monkeypatch.setenv("DB_PATH", str(legacy_db))
    db.init_db()
    # Second backfill pass must insert 0 rows and leave blocklist count untouched
    assert db.backfill_active_blocks() == 0

    with TestClient(app) as client:
        ensure_user_and_login(client)
        blocks = client.get("/blocklist").json()
        assert len(blocks) == 2

        res = client.get("/approvals").json()
        assert res["total"] == 2
        assert res["pending_count"] == 0
        assert res["approved_count"] == 2

        by_block = {item["executed_block_id"]: item for item in res["approvals"]}
        assert set(by_block.keys()) == {10, 11}

        auto_rec = by_block[10]
        assert auto_rec["origin"] == "AUTO"
        assert auto_rec["is_manual_override"] is False
        assert auto_rec["backfilled"] is True
        assert auto_rec["execution_status"] == "EXECUTED"
        assert auto_rec["expires_at"] == future_iso
        assert auto_rec["attack_classification"] == "DoS"

        admin_rec = by_block[11]
        assert admin_rec["origin"] == "ADMIN"
        assert admin_rec["is_manual_override"] is True
        assert admin_rec["backfilled"] is True
        assert admin_rec["expires_at"] is None
        assert admin_rec["reason"] == "Legacy emergency permanent block"

        # Backfill must not generate unread spam notifications
        assert client.get("/notifications/unread-count").json() == {"unread_count": 0}


@pytest.mark.parametrize("duration_minutes", [5, 15, 30, 60, 360, 1440])
def test_reviewer_selected_temporary_durations_and_expiry_from_approval_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, duration_minutes: int
) -> None:
    """Every allowed temporary duration executes cleanly and computes expires_at from approval time."""
    db_file = tmp_path / f"dur_{duration_minutes}.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    detect_time = db.utc_now() - timedelta(minutes=45)
    ts_detect = db.to_iso(detect_time)
    fid = db.record_flow(
        ts=ts_detect, src_ip="203.0.113.150", dst_ip="10.0.1.10",
        protocol_type="tcp", service="http", label="DoS",
        confidence=0.98, action="blocked", latency_ms=2.1,
    )
    aid = db.record_alert(
        flow_id=fid, ts=ts_detect, src_ip="203.0.113.150",
        attack_type="DoS", confidence=0.98, severity="high",
    )
    proposal, created = db.create_or_get_ml_block_approval(
        alert_id=aid, flow_id=fid, source_ip="203.0.113.150",
        attack_classification="DoS", confidence=0.98, anomaly_score=0.45,
        detection_source="Both", severity="high", reason="DoS burst",
        block_duration_minutes=15, now=detect_time,
    )
    assert created is True
    assert proposal["block_duration_minutes"] == 15
    assert db.get_active_blocks(now=detect_time) == []

    # Approve 45 minutes later as ANALYST with the parameterized duration
    approval_time = detect_time + timedelta(minutes=45)
    approved = db.review_approval_request(
        proposal["id"],
        decision="APPROVED",
        block_duration_minutes=duration_minutes,
        permanent=False,
        reviewed_by="soc_analyst",
        reviewed_by_user_id=2,
        reviewer_role="ANALYST",
        now=approval_time,
    )

    expected_expiry = db.to_iso(approval_time + timedelta(minutes=duration_minutes))
    assert approved["status"] == "APPROVED"
    assert approved["execution_status"] == "EXECUTED"
    assert approved["block_duration_minutes"] == duration_minutes
    assert approved["is_permanent_block"] is False
    assert approved["block_expires_at"] == expected_expiry

    blocks = db.get_active_blocks(now=approval_time)
    assert len(blocks) == 1
    assert blocks[0]["expires_at"] == expected_expiry

    # Audit trail must capture selected duration & resulting expiry
    audit_notes = " ".join(e.get("note") or "" for e in approved["audit_history"])
    assert expected_expiry in audit_notes


def test_permanent_block_admin_only_and_invalid_duration_validation(
    admin_and_analyst_clients, samples: dict
) -> None:
    """ADMIN can approve permanent (expires_at=NULL); ANALYST is blocked (403); invalid inputs return 422."""
    admin_client, analyst_client, _, _ = admin_and_analyst_clients

    # Proposal 1: ANALYST attempts permanent block -> 403 Forbidden and stays PENDING
    dos1 = json.loads(json.dumps(samples["dos"]))
    dos1["src_ip"] = "203.0.113.161"
    aid1 = admin_client.post("/predict", json=dos1).json()["approval_request_id"]

    analyst_perm = analyst_client.post(
        f"/approvals/{aid1}/approve",
        json={"permanent": True, "reviewer_note": "Trying permanent"},
    )
    assert analyst_perm.status_code == 403
    assert analyst_client.get(f"/approvals/{aid1}").json()["status"] == "PENDING"
    assert admin_client.get("/blocklist").json() == []

    # Unsupported duration -> 422; conflicting permanent + minutes -> 422; duration on reject -> 422
    assert (
        admin_client.post(
            f"/approvals/{aid1}/approve",
            json={"block_duration_minutes": 42},
        ).status_code
        == 422
    )
    assert (
        admin_client.post(
            f"/approvals/{aid1}/approve",
            json={"permanent": True, "block_duration_minutes": 60},
        ).status_code
        == 422
    )
    assert (
        admin_client.post(
            f"/approvals/{aid1}/reject",
            json={"block_duration_minutes": 30},
        ).status_code
        == 422
    )

    # ADMIN approves aid1 as permanent -> blocklist expires_at MUST be NULL
    admin_perm = admin_client.post(
        f"/approvals/{aid1}/approve",
        json={"permanent": True, "reviewer_note": "Confirmed persistent attacker"},
    )
    assert admin_perm.status_code == 200
    pbody = admin_perm.json()
    assert pbody["status"] == "APPROVED"
    assert pbody["execution_status"] == "EXECUTED"
    assert pbody["is_permanent_block"] is True
    assert pbody["block_duration_minutes"] is None
    assert pbody["block_expires_at"] is None
    assert "Permanent" in (pbody["audit_history"][-1]["note"] or "")

    blocks = admin_client.get("/blocklist").json()
    assert len(blocks) == 1
    assert blocks[0]["ip"] == "203.0.113.161"
    assert blocks[0]["expires_at"] is None

    # Duplicate approval retry cannot duplicate blocklist row -> 409
    assert admin_client.post(f"/approvals/{aid1}/approve", json={"permanent": True}).status_code == 409
    assert len(admin_client.get("/blocklist").json()) == 1

    # Proposal 2: ANALYST selects 6 hours (360m) -> expires ~6h after approval
    dos2 = json.loads(json.dumps(samples["dos"]))
    dos2["src_ip"] = "203.0.113.162"
    aid2 = admin_client.post("/predict", json=dos2).json()["approval_request_id"]
    analyst_6h = analyst_client.post(
        f"/approvals/{aid2}/approve",
        json={"block_duration_minutes": 360, "reviewer_note": "6h quarantine"},
    )
    assert analyst_6h.status_code == 200
    b2 = analyst_6h.json()
    assert b2["block_duration_minutes"] == 360
    assert b2["is_permanent_block"] is False
    assert b2["block_expires_at"] is not None

    # Proposal 3: Rejecting never blocks
    dos3 = json.loads(json.dumps(samples["dos"]))
    dos3["src_ip"] = "203.0.113.163"
    aid3 = admin_client.post("/predict", json=dos3).json()["approval_request_id"]
    rej = analyst_client.post(f"/approvals/{aid3}/reject", json={"reviewer_note": "Benign"})
    assert rej.status_code == 200
    assert rej.json()["status"] == "REJECTED"
    assert rej.json()["execution_status"] == "SKIPPED"
    assert all(b["ip"] != "203.0.113.163" for b in admin_client.get("/blocklist").json())


def test_post_approvals_idempotent_for_pending_ip_and_respects_lifecycle(
    admin_and_analyst_clients,
) -> None:
    """POST /approvals reuses PENDING per IP+action, ignores terminal requests, and stays safe under concurrency."""
    admin_client, analyst_client, _, _ = admin_and_analyst_clients

    now_iso = db.to_iso(db.utc_now())
    f1 = db.record_flow(
        ts=now_iso, src_ip="203.0.113.13", dst_ip="10.0.1.10",
        protocol_type="tcp", service="http", label="DoS",
        confidence=0.88, action="flagged", latency_ms=2.0,
    )
    a1 = db.record_alert(
        flow_id=f1, ts=now_iso, src_ip="203.0.113.13",
        attack_type="DoS", confidence=0.88, severity="high",
    )
    f2 = db.record_flow(
        ts=now_iso, src_ip="203.0.113.13", dst_ip="10.0.1.10",
        protocol_type="tcp", service="http", label="Probe",
        confidence=0.86, action="flagged", latency_ms=2.0,
    )
    a2 = db.record_alert(
        flow_id=f2, ts=now_iso, src_ip="203.0.113.13",
        attack_type="Probe", confidence=0.86, severity="medium",
    )

    # First submission creates PENDING approval
    r1 = analyst_client.post(
        "/approvals",
        json={"alert_id": a1, "source_ip": "203.0.113.13", "proposed_action": "BLOCK"},
    )
    assert r1.status_code == 201
    b1 = r1.json()
    assert b1["status"] == "PENDING"
    assert b1["already_exists"] is False
    pending_id = b1["id"]

    # Repeated submission on SAME alert or DIFFERENT alert for SAME IP returns existing PENDING id cleanly
    r2 = analyst_client.post(
        "/approvals",
        json={"alert_id": a1, "source_ip": "203.0.113.13", "proposed_action": "BLOCK"},
    )
    assert r2.status_code == 200
    assert r2.json()["id"] == pending_id
    assert r2.json()["status"] == "PENDING"
    assert r2.json()["already_exists"] is True

    r3 = admin_client.post(
        "/approvals",
        json={"alert_id": a2, "source_ip": "203.0.113.13", "proposed_action": "BLOCK"},
    )
    assert r3.status_code == 200
    assert r3.json()["id"] == pending_id
    assert r3.json()["already_exists"] is True

    # Only 1 approval record and 1 notification created
    assert admin_client.get("/approvals").json()["total"] == 1
    assert admin_client.get("/notifications").json()["total"] == 1

    # Different proposed_action (INVESTIGATE) for same IP still creates its own PENDING row
    inv = analyst_client.post(
        "/approvals",
        json={"alert_id": a1, "source_ip": "203.0.113.13", "proposed_action": "INVESTIGATE"},
    )
    assert inv.status_code == 201
    assert inv.json()["id"] != pending_id

    # Reject pending BLOCK -> next POST /approvals for same IP creates a NEW PENDING request (not returning REJECTED)
    assert analyst_client.post(f"/approvals/{pending_id}/reject").status_code == 200
    after_reject = analyst_client.post(
        "/approvals",
        json={"alert_id": a2, "source_ip": "203.0.113.13", "proposed_action": "BLOCK"},
    )
    assert after_reject.status_code == 201
    second_id = after_reject.json()["id"]
    assert second_id != pending_id
    assert after_reject.json()["status"] == "PENDING"
    assert after_reject.json()["already_exists"] is False

    # Approve second BLOCK (30 min) -> preserves selected duration, subsequent POST /approvals creates a new PENDING (does not return APPROVED)
    app_resp = admin_client.post(
        f"/approvals/{second_id}/approve",
        json={"block_duration_minutes": 30},
    )
    assert app_resp.status_code == 200
    assert app_resp.json()["block_duration_minutes"] == 30
    after_approve = analyst_client.post(
        "/approvals",
        json={"alert_id": a2, "source_ip": "203.0.113.13", "proposed_action": "BLOCK"},
    )
    assert after_approve.status_code == 201
    third_id = after_approve.json()["id"]
    assert third_id not in {pending_id, second_id}

    # Expire third_id -> POST /approvals creates a new PENDING instead of returning EXPIRED
    past_iso = db.to_iso(db.utc_now() - timedelta(minutes=15))
    with db.get_connection() as conn:
        conn.execute(
            "UPDATE approval_requests SET expires_at = ? WHERE id = ?",
            (past_iso, third_id),
        )
    after_expire = analyst_client.post(
        "/approvals",
        json={"alert_id": a2, "source_ip": "203.0.113.13", "proposed_action": "BLOCK"},
    )
    assert after_expire.status_code == 201
    assert after_expire.json()["id"] not in {pending_id, second_id, third_id}
    assert admin_client.get(f"/approvals/{third_id}").json()["status"] == "EXPIRED"


def test_concurrent_duplicate_post_approvals_preserve_unique_constraint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent create_approval_request calls for the same IP+action yield exactly 1 PENDING row."""
    db_file = tmp_path / "concurrent_create_dup.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()
    ts = db.to_iso(db.utc_now())
    fid = db.record_flow(
        ts=ts, src_ip="203.0.113.77", dst_ip="10.0.1.10",
        protocol_type="tcp", service="http", label="DoS",
        confidence=0.89, action="flagged", latency_ms=2.0,
    )
    aid = db.record_alert(
        flow_id=fid, ts=ts, src_ip="203.0.113.77",
        attack_type="DoS", confidence=0.89, severity="high",
    )

    def _submit(idx: int) -> dict:
        return db.create_approval_request(
            alert_id=aid,
            proposed_action="BLOCK",
            source_ip="203.0.113.77",
            requested_by=f"analyst_{idx}",
            requested_by_user_id=idx + 1,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_submit, range(8)))

    ids = {r["id"] for r in results}
    assert len(ids) == 1
    assert sum(1 for r in results if not r["already_exists"]) == 1
    assert sum(1 for r in results if r["already_exists"]) == 7
    assert db.list_approval_requests()["pending_count"] == 1


