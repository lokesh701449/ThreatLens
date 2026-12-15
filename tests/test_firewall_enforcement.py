"""Phase 5 Step 1 tests for controlled firewall adapter enforcement architecture."""

from __future__ import annotations

import ast
from datetime import timedelta
import json
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend import db, firewall  # noqa: E402
from backend.firewall import (  # noqa: E402
    DryRunFirewallAdapter,
    FirewallError,
    MockFirewallAdapter,
    ProtectedIPError,
    create_firewall_adapter,
    is_real_firewall_enabled,
)
from backend.main import app, get_model_path  # noqa: E402
from tests.auth_helpers import ensure_user_and_login  # noqa: E402

SAMPLE_RECORDS_PATH = ROOT_DIR / "tests" / "sample_records.json"


@pytest.fixture()
def samples() -> dict:
    return json.loads(SAMPLE_RECORDS_PATH.read_text(encoding="utf-8"))


@pytest.fixture()
def firewall_clients(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    temp_db = tmp_path / "phase5_firewall.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))
    monkeypatch.setenv("THREATLENS_FIREWALL_ADAPTER", "mock")
    mock_adapter = MockFirewallAdapter()
    previous_adapter = firewall.get_firewall_adapter()

    try:
        with TestClient(app) as admin_client:
            with TestClient(app) as analyst_client:
                # Re-bind after both TestClient lifespans enter so both share one MockFirewallAdapter.
                app.state.firewall_adapter = mock_adapter
                firewall.set_firewall_adapter(mock_adapter)
                ensure_user_and_login(
                    admin_client,
                    username="fw_admin",
                    password="AdminStrongPass#2026",
                    role="ADMIN",
                )
                ensure_user_and_login(
                    analyst_client,
                    username="fw_analyst",
                    password="AnalystStrongPass#2026",
                    role="ANALYST",
                )
                yield admin_client, analyst_client, mock_adapter
    finally:
        app.state.firewall_adapter = previous_adapter
        firewall.set_firewall_adapter(previous_adapter)


def _seed_ml_block_proposal(src_ip: str = "203.0.113.55") -> tuple[int, int, int]:
    now = db.utc_now()
    ts = db.to_iso(now)
    fid = db.record_flow(
        ts=ts,
        src_ip=src_ip,
        dst_ip="10.0.1.10",
        protocol_type="tcp",
        service="http",
        label="DoS",
        confidence=0.99,
        action="blocked",
        latency_ms=2.0,
    )
    aid = db.record_alert(
        flow_id=fid,
        ts=ts,
        src_ip=src_ip,
        attack_type="DoS",
        confidence=0.99,
        severity="high",
    )
    proposal, created = db.create_or_get_ml_block_approval(
        alert_id=aid,
        flow_id=fid,
        source_ip=src_ip,
        attack_classification="DoS",
        confidence=0.99,
        anomaly_score=0.75,
        detection_source="Both",
        severity="high",
        reason="High-confidence DoS flood",
        block_duration_minutes=15,
        now=now,
    )
    assert created is True
    return fid, aid, int(proposal["id"])


def test_dry_run_adapter_and_os_safeguards(monkeypatch: pytest.MonkeyPatch) -> None:
    """DryRunFirewallAdapter is default, never runs OS commands, and real enforcement stays disabled."""
    assert is_real_firewall_enabled() is False

    fw_source = (ROOT_DIR / "backend" / "firewall.py").read_text(encoding="utf-8")
    tree = ast.parse(fw_source)
    imported_modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
    assert "subprocess" not in imported_modules
    assert "shutil" not in imported_modules
    assert "pty" not in imported_modules
    called_names = {
        node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
    }
    assert {"system", "popen", "execv", "execl", "spawnv"}.isdisjoint(called_names)

    default_adapter = create_firewall_adapter()
    assert isinstance(default_adapter, DryRunFirewallAdapter)
    assert default_adapter.adapter_name == "dry_run"
    assert default_adapter.is_real_enforcement is False
    assert default_adapter.is_dry_run is True

    op = default_adapter.add_block("203.0.113.10", 15, "Dry run validation")
    assert op.success is True
    assert op.dry_run is True
    assert op.real_enforcement is False
    assert op.firewall_status == "DRY_RUN"

    st = default_adapter.get_status("203.0.113.10")
    assert st.enforced is True
    assert st.dry_run is True
    assert st.real_enforcement is False

    hc = default_adapter.health_check()
    assert hc.healthy is True
    assert hc.real_enforcement_enabled is False
    assert hc.active_enforced_count == 1

    # Attempt to enable real firewall or OS adapter must fail closed cleanly.
    with pytest.raises(FirewallError):
        create_firewall_adapter("pf")

    monkeypatch.setenv("THREATLENS_FIREWALL_ENABLED", "true")
    with pytest.raises(FirewallError):
        create_firewall_adapter("dry_run")


def test_protected_ips_cannot_reach_firewall_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    """Loopback, link-local, gateway, and management IPs are refused by protected-IP checks."""
    monkeypatch.setenv("THREATLENS_GATEWAY_IP", "192.0.2.1")
    monkeypatch.setenv("THREATLENS_PROTECTED_IPS", "198.51.100.250")
    adapter = MockFirewallAdapter()

    for bad_ip in ("127.0.0.1", "::1", "0.0.0.0", "169.254.1.10", "192.0.2.1", "198.51.100.250"):
        with pytest.raises(ProtectedIPError):
            adapter.add_block(bad_ip, 15, "Should be blocked by safety guard")

    with pytest.raises(ProtectedIPError):
        adapter.add_block(
            "203.0.113.44",
            15,
            "Current operator connection",
            protected_ips={"203.0.113.44"},
        )
    assert adapter.active_blocks == {}


def test_only_approved_blocks_reach_firewall_adapter(firewall_clients, samples: dict) -> None:
    """PENDING, REJECTED, EXPIRED, and APPROVED INVESTIGATE never invoke firewall add_block."""
    admin_client, analyst_client, mock_adapter = firewall_clients

    # 1. ML BLOCK prediction creates PENDING approval only -> zero adapter calls.
    dos = json.loads(json.dumps(samples["dos"]))
    dos["src_ip"] = "203.0.113.81"
    pred = admin_client.post("/predict", json=dos).json()
    aid_pending = pred["approval_request_id"]
    assert pred["approval_status"] == "PENDING"
    assert mock_adapter.calls == []
    assert mock_adapter.get_status("203.0.113.81").enforced is False

    # 2. REJECTED BLOCK -> skipped, zero adapter calls.
    rej = analyst_client.post(f"/approvals/{aid_pending}/reject", json={"reviewer_note": "FP"}).json()
    assert rej["status"] == "REJECTED"
    assert rej["execution_status"] == "SKIPPED"
    assert rej["firewall_status"] == "SKIPPED"
    assert mock_adapter.calls == []

    # 3. APPROVED INVESTIGATE -> skipped, zero adapter calls.
    _, alert_inv, _ = _seed_ml_block_proposal("203.0.113.82")
    inv_req = admin_client.post(
        "/approvals",
        json={"alert_id": alert_inv, "source_ip": "203.0.113.82", "proposed_action": "INVESTIGATE"},
    ).json()
    inv_app = analyst_client.post(f"/approvals/{inv_req['id']}/approve").json()
    assert inv_app["status"] == "APPROVED"
    assert inv_app["execution_status"] == "SKIPPED"
    assert inv_app["firewall_status"] == "SKIPPED"
    assert mock_adapter.calls == []

    # 4. EXPIRED BLOCK -> skipped, zero adapter calls.
    past = db.utc_now() - timedelta(minutes=20)
    past_ts = db.to_iso(past)
    exp_fid = db.record_flow(
        ts=past_ts, src_ip="203.0.113.83", dst_ip="10.0.1.10",
        protocol_type="tcp", service="http", label="DoS",
        confidence=0.98, action="blocked", latency_ms=1.8,
    )
    exp_aid = db.record_alert(
        flow_id=exp_fid, ts=past_ts, src_ip="203.0.113.83",
        attack_type="DoS", confidence=0.98, severity="high",
    )
    exp_req = db.create_approval_request(
        alert_id=exp_aid,
        source_ip="203.0.113.83",
        proposed_action="BLOCK",
        expires_in_minutes=5,
        now=past,
    )
    assert admin_client.post(f"/approvals/{exp_req['id']}/approve").status_code == 409
    exp_detail = admin_client.get(f"/approvals/{exp_req['id']}").json()
    assert exp_detail["status"] == "EXPIRED"
    assert exp_detail["firewall_status"] == "SKIPPED"
    assert mock_adapter.calls == []

    # 5. Direct /execute on non-APPROVED or non-BLOCK is blocked cleanly.
    assert admin_client.post(f"/approvals/{inv_req['id']}/execute").status_code == 422
    assert admin_client.post(f"/approvals/{exp_req['id']}/execute").status_code == 409

    # 6. APPROVED BLOCK reaches adapter with reviewer duration & records policy vs firewall state.
    _, _, ml_aid = _seed_ml_block_proposal("203.0.113.84")
    approved = analyst_client.post(
        f"/approvals/{ml_aid}/approve",
        json={"block_duration_minutes": 30, "reviewer_note": "Confirmed scan"},
    ).json()
    assert approved["status"] == "APPROVED"
    assert approved["execution_status"] == "EXECUTED"
    assert approved["firewall_adapter"] == "mock"
    assert approved["firewall_status"] == "MOCK_ENFORCED"
    assert approved["firewall_real_enforcement"] is False
    assert approved["rollback_status"] == "NONE"
    assert approved["audit_history"][-1]["adapter_name"] == "mock"
    assert approved["audit_history"][-1]["execution_status"] == "EXECUTED"

    add_calls = [c for c in mock_adapter.calls if c["action"] == "add_block"]
    assert len(add_calls) == 1
    assert add_calls[0]["ip"] == "203.0.113.84"
    assert add_calls[0]["duration"] == 30

    blocks = admin_client.get("/blocklist").json()
    assert len(blocks) == 1
    assert blocks[0]["ip"] == "203.0.113.84"
    assert blocks[0]["enforcement_state"] == "MOCK_ENFORCED"
    assert blocks[0]["firewall_adapter"] == "mock"

    fw_health = admin_client.get("/firewall/status").json()
    assert fw_health["adapter_name"] == "mock"
    assert fw_health["real_enforcement_enabled"] is False
    assert fw_health["active_enforced_count"] == 1
    assert fw_health["sqlite_active_policy_blocks"] == 1

    fw_ip = admin_client.get("/firewall/status/203.0.113.84").json()
    assert fw_ip["policy_blocked"] is True
    assert fw_ip["enforced"] is True
    assert fw_ip["real_enforcement"] is False


def test_duplicate_execution_is_idempotent(firewall_clients) -> None:
    """Re-executing an already-EXECUTED approval does not duplicate SQLite blocks or adapter calls."""
    admin_client, _, mock_adapter = firewall_clients
    _, _, ml_aid = _seed_ml_block_proposal("203.0.113.90")

    first = admin_client.post(
        f"/approvals/{ml_aid}/approve",
        json={"block_duration_minutes": 60},
    )
    assert first.status_code == 200
    assert first.json()["execution_status"] == "EXECUTED"
    assert len(mock_adapter.calls) == 1

    # Re-calling /approve stays 409 conflict.
    assert admin_client.post(f"/approvals/{ml_aid}/approve").status_code == 409

    # Calling /execute repeatedly is idempotent and makes zero extra adapter calls.
    dup1 = admin_client.post(f"/approvals/{ml_aid}/execute")
    dup2 = admin_client.post(f"/approvals/{ml_aid}/execute")
    assert dup1.status_code == 200
    assert dup2.status_code == 200
    assert dup1.json()["executed_block_id"] == first.json()["executed_block_id"]
    assert len(mock_adapter.calls) == 1
    assert len(admin_client.get("/blocklist").json()) == 1


def test_block_expiry_clears_policy_and_adapter_rule(firewall_clients) -> None:
    """Expiring a temporary approved block deactivates SQLite policy, clears adapter rule, and logs audit."""
    admin_client, _, mock_adapter = firewall_clients
    t0 = db.utc_now()
    _, _, ml_aid = _seed_ml_block_proposal("203.0.113.95")

    approved = db.review_approval_request(
        ml_aid,
        decision="APPROVED",
        block_duration_minutes=5,
        reviewed_by="fw_admin",
        reviewed_by_user_id=1,
        reviewer_role="ADMIN",
        firewall_adapter=mock_adapter,
        now=t0,
    )
    assert approved["execution_status"] == "EXECUTED"
    assert mock_adapter.get_status("203.0.113.95", now=t0).enforced is True

    # Before 5 minutes, block remains active.
    cleaned_early = db.sync_expired_blocks(
        now=t0 + timedelta(minutes=3), firewall_adapter=mock_adapter
    )
    assert cleaned_early == []
    assert len(db.get_active_blocks(now=t0 + timedelta(minutes=3))) == 1

    # After 5 minutes, expiry cleans SQLite policy + adapter rule and records audit.
    cleaned_late = db.sync_expired_blocks(
        now=t0 + timedelta(minutes=6), firewall_adapter=mock_adapter
    )
    assert cleaned_late == ["203.0.113.95"]
    assert db.get_active_blocks(now=t0 + timedelta(minutes=6)) == []
    assert mock_adapter.get_status("203.0.113.95", now=t0 + timedelta(minutes=6)).enforced is False

    detail = admin_client.get(f"/approvals/{ml_aid}").json()
    assert detail["firewall_status"] == "EXPIRED"
    assert any(e["event_type"] == "ENFORCEMENT_EXPIRED" for e in detail["audit_history"])


def test_adapter_failure_rolls_back_sqlite_policy_and_supports_retry(firewall_clients) -> None:
    """Adapter add_block failure leaves SQLite blocklist clean, logs FAILED/ROLLED_BACK, and retries safely."""
    admin_client, _, mock_adapter = firewall_clients
    _, _, ml_aid = _seed_ml_block_proposal("203.0.113.98")

    mock_adapter.fail_on_add = True
    mock_adapter.failure_message = "Simulated firewall socket timeout"

    failed = admin_client.post(
        f"/approvals/{ml_aid}/approve",
        json={"block_duration_minutes": 15},
    )
    assert failed.status_code == 200
    fbody = failed.json()
    assert fbody["status"] == "APPROVED"
    assert fbody["execution_status"] == "FAILED"
    assert fbody["firewall_adapter"] == "mock"
    assert fbody["firewall_status"] == "FAILED"
    assert "Simulated firewall socket timeout" in (fbody["firewall_error"] or "")
    assert fbody["rollback_status"] == "ROLLED_BACK"
    assert admin_client.get("/blocklist").json() == []
    assert mock_adapter.get_status("203.0.113.98").enforced is False

    fail_audit = fbody["audit_history"][-1]
    assert fail_audit["event_type"] == "EXECUTION_FAILED"
    assert fail_audit["adapter_name"] == "mock"
    assert fail_audit["execution_status"] == "FAILED"
    assert "Simulated firewall socket timeout" in (fail_audit["error_detail"] or "")
    assert "Rolled back" in (fail_audit["rollback_info"] or "")

    # Recover adapter and retry via /execute -> succeeds cleanly!
    mock_adapter.fail_on_add = False
    retried = admin_client.post(f"/approvals/{ml_aid}/execute")
    assert retried.status_code == 200
    rbody = retried.json()
    assert rbody["execution_status"] == "EXECUTED"
    assert rbody["firewall_status"] == "MOCK_ENFORCED"
    assert rbody["rollback_status"] == "NONE"
    assert len(admin_client.get("/blocklist").json()) == 1
    assert mock_adapter.get_status("203.0.113.98").enforced is True


def test_compensating_rollback_when_db_fails_after_adapter_add(firewall_clients, monkeypatch: pytest.MonkeyPatch) -> None:
    """If DB update fails after adapter.add_block succeeds, adapter.remove_block compensates automatically."""
    admin_client, _, mock_adapter = firewall_clients
    _, _, ml_aid = _seed_ml_block_proposal("203.0.113.99")

    orig_record_audit = db._record_approval_audit

    def fail_on_executed_audit(conn, **kwargs):
        if kwargs.get("event_type") == "EXECUTED":
            raise RuntimeError("Simulated post-adapter audit write crash")
        return orig_record_audit(conn, **kwargs)

    monkeypatch.setattr(db, "_record_approval_audit", fail_on_executed_audit)
    res = admin_client.post(f"/approvals/{ml_aid}/approve")
    monkeypatch.setattr(db, "_record_approval_audit", orig_record_audit)

    assert res.status_code == 200
    body = res.json()
    assert body["execution_status"] == "FAILED"
    assert body["rollback_status"] == "ROLLED_BACK"
    assert admin_client.get("/blocklist").json() == []
    assert mock_adapter.get_status("203.0.113.99").enforced is False
    assert [c["action"] for c in mock_adapter.calls] == ["add_block", "remove_block"]


def test_operator_rollback_and_adapter_rollback_failure(firewall_clients) -> None:
    """ADMIN can roll back an executed approval cleanly; RBAC blocks ANALYST; remove failure preserves state."""
    admin_client, analyst_client, mock_adapter = firewall_clients
    _, _, ml_aid = _seed_ml_block_proposal("203.0.113.105")

    assert admin_client.post(f"/approvals/{ml_aid}/approve").status_code == 200
    assert mock_adapter.get_status("203.0.113.105").enforced is True

    # ANALYST cannot execute or roll back.
    assert analyst_client.post(f"/approvals/{ml_aid}/execute").status_code == 403
    assert analyst_client.post(f"/approvals/{ml_aid}/rollback").status_code == 403

    # If adapter.remove_block fails, rollback reports ROLLBACK_FAILED and leaves blocklist untouched.
    mock_adapter.fail_on_remove = True
    failed_rb = admin_client.post(
        f"/approvals/{ml_aid}/rollback",
        json={"reason": "Attempt rollback during outage"},
    )
    assert failed_rb.status_code == 200
    assert failed_rb.json()["rollback_status"] == "ROLLBACK_FAILED"
    assert len(admin_client.get("/blocklist").json()) == 1
    assert failed_rb.json()["audit_history"][-1]["event_type"] == "ENFORCEMENT_ROLLBACK_FAILED"

    # Once adapter recovers, rollback succeeds cleanly and cleans both adapter and SQLite blocklist.
    mock_adapter.fail_on_remove = False
    ok_rb = admin_client.post(
        f"/approvals/{ml_aid}/rollback",
        json={"reason": "Confirmed false positive"},
    )
    assert ok_rb.status_code == 200
    body = ok_rb.json()
    assert body["firewall_status"] == "ROLLED_BACK"
    assert body["rollback_status"] == "ROLLED_BACK"
    assert admin_client.get("/blocklist").json() == []
    assert mock_adapter.get_status("203.0.113.105").enforced is False
    assert body["audit_history"][-1]["event_type"] == "ENFORCEMENT_ROLLED_BACK"
    assert body["audit_history"][-1]["adapter_name"] == "mock"
    assert "Confirmed false positive" in (body["audit_history"][-1]["rollback_info"] or "")


def test_admin_emergency_override_respects_adapter_and_protected_ips(firewall_clients) -> None:
    """Manual admin emergency block records adapter enforcement and fails safely on adapter/protected errors."""
    admin_client, _, mock_adapter = firewall_clients

    ok = admin_client.post(
        "/blocklist",
        json={"ip": "198.51.100.70", "reason": "Emergency containment", "minutes": 30},
    )
    assert ok.status_code == 200
    assert ok.json()["block"]["enforcement_state"] == "MOCK_ENFORCED"
    assert ok.json()["block"]["firewall_adapter"] == "mock"
    assert mock_adapter.get_status("198.51.100.70").enforced is True

    # Loopback / protected IP fails safely (HTTP 400) without writing blocklist row.
    prot = admin_client.post(
        "/blocklist",
        json={"ip": "127.0.0.1", "reason": "Bad target", "minutes": 15},
    )
    assert prot.status_code == 400
    assert all(b["ip"] != "127.0.0.1" for b in admin_client.get("/blocklist").json())

    # Adapter failure on direct override rolls back and returns 502 without falsely blocking.
    mock_adapter.fail_on_add = True
    fail_direct = admin_client.post(
        "/traffic-controls",
        json={"ip": "198.51.100.71", "policy_type": "block", "reason": "Test fail", "minutes": 15},
    )
    assert fail_direct.status_code == 502
    assert all(b["ip"] != "198.51.100.71" for b in admin_client.get("/blocklist").json())


def test_firewall_overview_metrics_active_rules_expiry_failure_and_rollback_visibility(
    firewall_clients,
) -> None:
    """GET /firewall/overview surfaces accurate health, metrics, active rules, failures, expiry, and rollbacks."""
    admin_client, analyst_client, mock_adapter = firewall_clients

    # 1. Active approved simulated block (#1)
    _, _, a_active = _seed_ml_block_proposal("203.0.113.111")
    res1 = analyst_client.post(
        f"/approvals/{a_active}/approve",
        json={"block_duration_minutes": 30, "reviewer_note": "Confirmed DoS"},
    )
    assert res1.status_code == 200

    # 2. Temporary block (#2) approved in past so expiry sweep transitions it to EXPIRED
    t_past = db.utc_now() - timedelta(minutes=20)
    _, _, a_exp = _seed_ml_block_proposal("203.0.113.112")
    db.review_approval_request(
        a_exp,
        decision="APPROVED",
        block_duration_minutes=5,
        reviewed_by="fw_admin",
        reviewed_by_user_id=1,
        reviewer_role="ADMIN",
        firewall_adapter=mock_adapter,
        now=t_past,
    )
    sync_res = admin_client.post("/firewall/sync-expired")
    assert sync_res.status_code == 200
    assert "203.0.113.112" in sync_res.json()["cleaned_ips"]

    # 3. Failed execution (#3)
    _, _, a_fail = _seed_ml_block_proposal("203.0.113.113")
    mock_adapter.fail_on_add = True
    mock_adapter.failure_message = "Simulated rule add refusal"
    res3 = admin_client.post(f"/approvals/{a_fail}/approve")
    assert res3.status_code == 200
    mock_adapter.fail_on_add = False

    # 4. Executed then operator rolled back (#4)
    _, _, a_rb = _seed_ml_block_proposal("203.0.113.114")
    assert admin_client.post(f"/approvals/{a_rb}/approve").status_code == 200
    rb_res = admin_client.post(
        f"/approvals/{a_rb}/rollback",
        json={"reason": "Verification rollback"},
    )
    assert rb_res.status_code == 200

    # Both ADMIN and ANALYST can inspect GET /firewall/overview
    ov_admin = admin_client.get("/firewall/overview")
    ov_analyst = analyst_client.get("/firewall/overview")
    assert ov_admin.status_code == 200
    assert ov_analyst.status_code == 200
    ov = ov_analyst.json()

    assert ov["health"]["adapter_name"] == "mock"
    assert ov["health"]["mode"] == "MOCK"
    assert ov["health"]["os_enforcement_status"] == "DISABLED"
    assert ov["health"]["real_enforcement_enabled"] is False
    assert ov["health"]["healthy"] is True

    metrics = ov["metrics"]
    assert metrics["total_approved_requests"] == 4
    assert metrics["successfully_simulated_blocks"] == 2  # a_active + a_exp (both EXECUTED, not rolled back)
    assert metrics["failed_executions"] == 1
    assert metrics["expired_rules"] == 1
    assert metrics["rolled_back_rules"] == 2  # a_fail (auto SQLite rollback) + a_rb (operator rollback)
    assert metrics["active_simulated_rules"] == 1

    assert len(ov["active_rules"]) == 1
    active_rule = ov["active_rules"][0]
    assert active_rule["ip"] == "203.0.113.111"
    assert active_rule["approval_id"] == a_active
    assert active_rule["duration_minutes"] == 30
    assert active_rule["created_at"]
    assert active_rule["expires_at"]
    assert active_rule["mode"] == "MOCK"
    assert active_rule["real_enforcement"] is False

    events = {item["event_type"] for item in ov["execution_history"]}
    assert {
        "EXECUTED",
        "ENFORCEMENT_EXPIRED",
        "EXECUTION_FAILED",
        "ENFORCEMENT_ROLLED_BACK",
    }.issubset(events)

    failed_items = [
        item for item in ov["execution_history"] if item["event_type"] == "EXECUTION_FAILED"
    ]
    assert len(failed_items) == 1
    assert failed_items[0]["adapter_name"] == "mock"
    assert "Simulated rule add refusal" in (failed_items[0]["error_detail"] or "")

    rb_items = [
        item for item in ov["execution_history"] if item["event_type"] == "ENFORCEMENT_ROLLED_BACK"
    ]
    assert len(rb_items) == 1
    assert "Verification rollback" in (rb_items[0]["rollback_info"] or "")


def test_admin_dry_run_test_and_rbac_permissions(
    firewall_clients, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADMIN can run non-destructive dry-run tests & protected checks; ANALYST gets 403 on write endpoints."""
    admin_client, analyst_client, _ = firewall_clients
    monkeypatch.setenv("THREATLENS_GATEWAY_IP", "192.0.2.254")

    # ANALYST cannot trigger dry-run tests or expiry syncs
    assert (
        analyst_client.post(
            "/firewall/dry-run-test",
            json={"ip": "203.0.113.120", "duration_minutes": 15, "reason": "Unauthorized test"},
        ).status_code
        == 403
    )
    assert analyst_client.post("/firewall/sync-expired").status_code == 403

    # ANALYST can inspect GET /firewall/status/{ip} including protected warning fields
    st_prot = analyst_client.get("/firewall/status/127.0.0.1")
    assert st_prot.status_code == 200
    assert st_prot.json()["is_protected"] is True
    assert "loopback" in (st_prot.json()["protected_reason"] or "").lower()

    # ADMIN dry-run on valid enforceable IP succeeds cleanly with ZERO SQLite mutations
    ok_test = admin_client.post(
        "/firewall/dry-run-test",
        json={"ip": "203.0.113.120", "duration_minutes": 30, "reason": "Dashboard smoke test"},
    )
    assert ok_test.status_code == 200
    ok_body = ok_test.json()
    assert ok_body["status"] == "DRY_RUN_OK"
    assert ok_body["allowed"] is True
    assert ok_body["is_protected"] is False
    assert ok_body["dry_run"] is True
    assert ok_body["real_enforcement"] is False
    assert ok_body["adapter_name"] == "dry_run"
    assert ok_body["expires_at"] is not None
    assert admin_client.get("/blocklist").json() == []
    assert admin_client.get("/approvals").json()["total"] == 0

    # ADMIN dry-run on protected gateway or loopback IP refuses cleanly with warning
    for prot_ip in ("127.0.0.1", "192.0.2.254"):
        prot_test = admin_client.post(
            "/firewall/dry-run-test",
            json={"ip": prot_ip, "duration_minutes": 15, "reason": "Should warn"},
        )
        assert prot_test.status_code == 200
        pbody = prot_test.json()
        assert pbody["status"] == "PROTECTED_REFUSED"
        assert pbody["allowed"] is False
        assert pbody["is_protected"] is True
        assert pbody["protected_reason"] is not None
        assert pbody["real_enforcement"] is False

    # Unauthenticated access stays rejected (401)
    with TestClient(app) as anon:
        assert anon.get("/firewall/overview").status_code == 401
        assert anon.get("/firewall/status").status_code == 401
