"""Tests for ThreatLens Traffic Controls: Block, Allowlist, Monitor-only, Precedence, and Audit."""

from __future__ import annotations

from datetime import timedelta
import json
from pathlib import Path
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
def samples() -> dict:
    return json.loads(SAMPLE_RECORDS_PATH.read_text(encoding="utf-8"))


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact not found at {model_path}")

    temp_db = tmp_path / "test_traffic_controls.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))

    with TestClient(app) as test_client:
        ensure_user_and_login(test_client)
        yield test_client


def test_manual_block_normal_and_suspicious_ip(
    client: TestClient, samples: dict
) -> None:
    """Manual block drops traffic even when ML would classify the payload as Normal."""
    normal_ip = samples["normal"]["src_ip"]
    res = client.post(
        "/traffic-controls",
        json={
            "ip": normal_ip,
            "policy_type": "block",
            "reason": "Manual block on normal host",
            "minutes": None,  # permanent block
        },
    )
    assert res.status_code == 200
    assert res.json()["policy"]["is_permanent"] is True

    # Sending Normal payload from manually blocked IP must still drop pre-ML.
    pred = client.post("/predict", json=samples["normal"])
    assert pred.status_code == 200
    body = pred.json()
    assert body["action"] == "dropped_blocked_ip"
    assert body["detection_source"] == "Manual Block"
    assert body["detection_status"] == "Blocked by manual administrator policy"

    # Manual block on suspicious DoS IP also drops pre-ML.
    dos_ip = samples["dos"]["src_ip"]
    res2 = client.post(
        "/traffic-controls",
        json={
            "ip": dos_ip,
            "policy_type": "block",
            "reason": "Manual block suspicious host",
            "minutes": 30,
        },
    )
    assert res2.status_code == 200
    pred2 = client.post("/predict", json=samples["dos"]).json()
    assert pred2["action"] == "dropped_blocked_ip"
    assert pred2["detection_source"] == "Manual Block"

    tc_state = client.get("/traffic-controls").json()
    assert tc_state["summary"]["manual_blocked_count"] == 2
    assert len(tc_state["audit_history"]) >= 2


def test_allowlist_normal_and_overrides_automatic_ml_blocking(
    client: TestClient, samples: dict
) -> None:
    """Allowlist lets Normal traffic pass and overrides automatic ML DoS blocking."""
    normal_ip = samples["normal"]["src_ip"]
    client.post(
        "/traffic-controls",
        json={
            "ip": normal_ip,
            "policy_type": "allowlist",
            "reason": "Trusted internal scanner",
            "minutes": 60,
        },
    )
    norm_pred = client.post("/predict", json=samples["normal"]).json()
    assert norm_pred["action"] == "allowed"
    assert norm_pred["detection_source"] == "Allowlist"

    # Trigger an ML block proposal on DoS IP and approve it first.
    dos_payload = json.loads(json.dumps(samples["dos"]))
    dos_ip = dos_payload["src_ip"]
    auto_pred = client.post("/predict", json=dos_payload).json()
    assert auto_pred["action"] == "blocked"
    assert auto_pred["approval_request_id"] is not None
    assert (
        client.post(f"/approvals/{auto_pred['approval_request_id']}/approve").status_code
        == 200
    )
    assert len(client.get("/blocklist").json()) == 1

    # Adding an allowlist clears the automatic ML block and overrides ML blocking.
    allow_resp = client.post(
        "/traffic-controls",
        json={
            "ip": dos_ip,
            "policy_type": "allowlist",
            "reason": "Authorized pentest host",
            "minutes": 60,
        },
    )
    assert allow_resp.status_code == 200
    assert client.get("/blocklist").json() == []

    after_allow = client.post("/predict", json=dos_payload).json()
    assert after_allow["predicted_class"] == "DoS"
    assert after_allow["action"] == "allowed"
    assert after_allow["detection_source"] == "Allowlist"
    assert client.get("/blocklist").json() == []


def test_manual_block_precedence_and_conflict_handling(
    client: TestClient, samples: dict
) -> None:
    """Manual block overrides allowlist, and allowlist refuses silently overriding manual block."""
    target_ip = samples["dos"]["src_ip"]

    # 1. Manual block first -> allowlist without force is rejected with 409 Conflict.
    assert (
        client.post(
            "/traffic-controls",
            json={
                "ip": target_ip,
                "policy_type": "block",
                "reason": "Incident containment",
                "minutes": 30,
            },
        ).status_code
        == 200
    )

    conflict_resp = client.post(
        "/traffic-controls",
        json={
            "ip": target_ip,
            "policy_type": "allowlist",
            "reason": "Requested exception",
            "minutes": 30,
        },
    )
    assert conflict_resp.status_code == 409

    # Remove manual block, add allowlist, then add manual block -> manual block wins!
    assert (
        client.delete(f"/traffic-controls/block/{target_ip}").status_code == 200
    )
    assert (
        client.post(
            "/traffic-controls",
            json={
                "ip": target_ip,
                "policy_type": "allowlist",
                "reason": "Trusted host",
                "minutes": 60,
            },
        ).status_code
        == 200
    )
    block_over_allow = client.post(
        "/traffic-controls",
        json={
            "ip": target_ip,
            "policy_type": "block",
            "reason": "Compromised host override",
            "minutes": 60,
        },
    )
    assert block_over_allow.status_code == 200
    assert block_over_allow.json()["conflict_warning"] is not None

    state = client.get("/traffic-controls").json()
    assert state["summary"]["conflict_count"] == 1
    assert any(p["has_conflict"] for p in state["active_policies"])

    # Traffic must still be dropped because Manual Block takes precedence #1.
    pred = client.post("/predict", json=samples["dos"]).json()
    assert pred["action"] == "dropped_blocked_ip"
    assert pred["detection_source"] == "Manual Block"


def test_monitor_only_policy_records_stats_without_blocking(
    client: TestClient, samples: dict
) -> None:
    """Monitor-only marks IP for observation without blocking Normal or altering flow capture."""
    norm_ip = samples["normal"]["src_ip"]
    res = client.post(
        "/traffic-controls",
        json={
            "ip": norm_ip,
            "policy_type": "monitor",
            "reason": "Baseline observation",
            "minutes": 30,
        },
    )
    assert res.status_code == 200
    assert client.get("/blocklist").json() == []

    p1 = client.post("/predict", json=samples["normal"]).json()
    assert p1["action"] == "allowed"
    assert "Monitor-only active" in p1["detection_reason"]

    # Send a DoS flow from the monitored IP; normal RF decision applies (not blocked by monitor policy itself).
    dos_from_monitored = json.loads(json.dumps(samples["dos"]))
    dos_from_monitored["src_ip"] = norm_ip
    p2 = client.post("/predict", json=dos_from_monitored).json()
    assert p2["predicted_class"] == "DoS"

    tc_state = client.get("/traffic-controls").json()
    assert tc_state["summary"]["monitored_count"] == 1
    assert len(tc_state["monitored_stats"]) == 1
    stat = tc_state["monitored_stats"][0]
    assert stat["ip"] == norm_ip
    assert stat["total_flows"] == 2
    assert stat["normal_flows"] == 1
    assert stat["attack_flows"] == 1


def test_temporary_policy_expiry_not_treated_as_active(
    client: TestClient, samples: dict
) -> None:
    """Expired allowlist, monitor, and block policies are deactivated and ignored."""
    ip = samples["dos"]["src_ip"]
    now = db.utc_now()
    past = db.to_iso(now - timedelta(minutes=2))
    created = db.to_iso(now - timedelta(minutes=17))

    with db.get_connection() as conn:
        conn.execute(
            """
            INSERT INTO ip_policies (ip, policy_type, reason, created_at, expires_at, created_by, active)
            VALUES (?, 'allowlist', 'Expired allowlist', ?, ?, 'admin', 1)
            """,
            (ip, created, past),
        )
        conn.execute(
            """
            INSERT INTO ip_policies (ip, policy_type, reason, created_at, expires_at, created_by, active)
            VALUES (?, 'monitor', 'Expired monitor', ?, ?, 'admin', 1)
            """,
            (ip, created, past),
        )

    tc_state = client.get("/traffic-controls").json()
    assert tc_state["summary"]["allowlisted_count"] == 0
    assert tc_state["summary"]["monitored_count"] == 0

    # Because allowlist expired, DoS sample follows normal RF blocking policy again.
    pred = client.post("/predict", json=samples["dos"]).json()
    assert pred["action"] == "blocked"


def test_invalid_ip_addresses_rejected(client: TestClient) -> None:
    """Malformed IP inputs are rejected cleanly with HTTP 422."""
    for bad_ip in ("not-an-ip", "999.999.1.1", "203.0.113.10 bad"):
        r1 = client.post(
            "/traffic-controls",
            json={
                "ip": bad_ip,
                "policy_type": "block",
                "reason": "Test invalid",
                "minutes": 15,
            },
        )
        assert r1.status_code == 422

        r2 = client.post(
            "/blocklist",
            json={"ip": bad_ip, "reason": "Test invalid", "minutes": 15},
        )
        assert r2.status_code == 422

    assert client.delete("/blocklist/not-an-ip").status_code == 422
    assert client.delete("/traffic-controls/block/not-an-ip").status_code == 422
