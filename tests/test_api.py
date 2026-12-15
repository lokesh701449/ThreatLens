"""Integration tests for the ThreatLens FastAPI backend."""

from datetime import timedelta
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

# Ensure project root is on sys.path when invoked via `pytest tests/test_api.py`.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend import db  # noqa: E402
from backend.main import app, get_model_path  # noqa: E402
from tests.auth_helpers import ensure_user_and_login  # noqa: E402

SAMPLE_RECORDS_PATH = ROOT_DIR / "tests" / "sample_records.json"


@pytest.fixture()
def samples() -> dict:
    """Load real Normal and DoS sample payloads from tests/sample_records.json."""
    return json.loads(SAMPLE_RECORDS_PATH.read_text(encoding="utf-8"))


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a TestClient backed by a temporary SQLite database via DB_PATH."""
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(
            f"Model artifact not found at {model_path}. Run `python -m ml.train` first."
        )

    temp_db = tmp_path / "test_netguard.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))

    with TestClient(app) as test_client:
        ensure_user_and_login(test_client)
        yield test_client


def test_health(client: TestClient) -> None:
    """GET /health confirms service is ok and model loaded at startup."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "model_loaded": True}


def test_predict_missing_feature_returns_422(client: TestClient, samples: dict) -> None:
    """Omitting any required feature returns HTTP 422."""
    payload = json.loads(json.dumps(samples["normal"]))
    del payload["features"]["duration"]
    resp = client.post("/predict", json=payload)
    assert resp.status_code == 422


def test_predict_allows_unknown_categorical_value(
    client: TestClient, samples: dict
) -> None:
    """Unknown categorical values are handled gracefully by OneHotEncoder."""
    payload = json.loads(json.dumps(samples["normal"]))
    payload["features"]["service"] = "unseen_custom_service"
    resp = client.post("/predict", json=payload)
    assert resp.status_code == 200
    assert resp.json()["action"] in {"allowed", "logged", "flagged", "blocked"}


def test_predict_normal_allowed_without_alert(
    client: TestClient, samples: dict
) -> None:
    """Normal traffic is allowed and generates no alerts or blocks."""
    resp = client.post("/predict", json=samples["normal"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["label"] == "Normal"
    assert body["is_attack"] is False
    assert body["action"] == "allowed"
    assert body["confidence"] >= 0.9

    assert client.get("/alerts").json() == []
    assert client.get("/blocklist").json() == []


def test_auto_block_and_skip_model_on_subsequent_drop(
    client: TestClient, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """High-confidence DoS creates an alert + pending HITL proposal; approving drops subsequent flows."""
    first = client.post("/predict", json=samples["dos"])
    assert first.status_code == 200
    first_body = first.json()
    assert first_body["label"] == "DoS"
    assert first_body["is_attack"] is True
    assert first_body["confidence"] >= 0.95
    assert first_body["action"] == "blocked"
    assert first_body["approval_request_id"] is not None
    assert first_body["approval_status"] == "PENDING"

    alerts = client.get("/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["attack_type"] == "DoS"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["src_ip"] == samples["dos"]["src_ip"]

    # HITL: Blocklist stays empty until human review approves the proposal.
    assert client.get("/blocklist").json() == []

    approve = client.post(
        f"/approvals/{first_body['approval_request_id']}/approve",
        json={"reviewer_note": "Approved DoS mitigation"},
    )
    assert approve.status_code == 200
    assert approve.json()["execution_status"] == "EXECUTED"

    blocks = client.get("/blocklist").json()
    assert len(blocks) == 1
    assert blocks[0]["ip"] == samples["dos"]["src_ip"]
    assert blocks[0]["blocked_by"] == "ml_approved"

    # Replace predict_proba to prove model inference is skipped for approved blocked IPs.
    def fail_if_called(*args, **kwargs):
        raise AssertionError("Model inference should be skipped for blocked IP")

    monkeypatch.setattr(app.state.model, "predict_proba", fail_if_called)

    second = client.post("/predict", json=samples["dos"])
    assert second.status_code == 200
    second_body = second.json()
    assert second_body["action"] == "dropped_blocked_ip"
    assert second_body["label"] is None
    assert second_body["confidence"] is None
    assert second_body["is_attack"] is False


def test_alerts_filtering_and_stats_structure(
    client: TestClient, samples: dict
) -> None:
    """Verify GET /alerts filters and GET /stats Section 6.4 schema."""
    client.post("/predict", json=samples["normal"])
    dos_res = client.post("/predict", json=samples["dos"]).json()
    assert client.post(f"/approvals/{dos_res['approval_request_id']}/approve").status_code == 200
    client.post("/predict", json=samples["dos"])  # dropped by approved blocklist entry

    assert len(client.get("/alerts?limit=50&attack_type=DoS").json()) == 1
    assert client.get("/alerts?limit=50&attack_type=Probe").json() == []

    stats_resp = client.get("/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()

    expected_keys = {
        "total_flows",
        "total_attacks",
        "dropped_by_blocklist",
        "active_blocks",
        "attacks_by_type",
        "flows_per_minute",
        "top_source_ips",
        "avg_latency_ms",
    }
    assert set(stats.keys()) == expected_keys
    assert stats["total_flows"] == 3
    assert stats["total_attacks"] == 1
    assert stats["dropped_by_blocklist"] == 1
    assert stats["active_blocks"] == 1
    assert stats["attacks_by_type"] == {"DoS": 1, "Probe": 0, "R2L": 0, "U2R": 0}
    assert len(stats["flows_per_minute"]) >= 1
    assert stats["top_source_ips"] == [{"ip": samples["dos"]["src_ip"], "count": 1}]
    assert stats["avg_latency_ms"] >= 0.0


def test_manual_block_no_duplicates_unblock_and_reset(
    client: TestClient, samples: dict
) -> None:
    """Verify manual block, duplicate-block guard, unblock, and reset."""
    ip = "198.51.100.25"
    res1 = client.post(
        "/blocklist", json={"ip": ip, "reason": "Manual test", "minutes": 15}
    )
    assert res1.status_code == 200
    assert res1.json()["status"] == "blocked"

    # Second block for same active IP must not create a duplicate row.
    res2 = client.post(
        "/blocklist", json={"ip": ip, "reason": "Duplicate test", "minutes": 15}
    )
    assert res2.status_code == 200
    assert res2.json()["status"] == "already_blocked"
    assert len(client.get("/blocklist").json()) == 1

    # Unblock and verify active blocklist is empty.
    unblock_resp = client.delete(f"/blocklist/{ip}")
    assert unblock_resp.status_code == 200
    assert unblock_resp.json()["updated"] == 1
    assert client.get("/blocklist").json() == []

    # Add traffic, then verify /reset clears everything.
    client.post("/predict", json=samples["normal"])
    client.post("/predict", json=samples["dos"])
    reset_resp = client.post("/reset")
    assert reset_resp.status_code == 200
    assert client.get("/alerts").json() == []
    assert client.get("/blocklist").json() == []
    stats = client.get("/stats").json()
    assert stats["total_flows"] == 0
    assert stats["active_blocks"] == 0


def test_block_expiry_is_respected(client: TestClient, samples: dict) -> None:
    """Expired blocklist entries are ignored by /blocklist and /predict."""
    now = db.utc_now()
    past = db.to_iso(now - timedelta(minutes=1))
    blocked_at = db.to_iso(now - timedelta(minutes=16))

    ip = samples["normal"]["src_ip"]
    with db.get_connection() as conn:
        conn.execute(
            """
            INSERT INTO blocklist (ip, reason, blocked_at, expires_at, blocked_by, active)
            VALUES (?, 'Expired test', ?, ?, 'auto', 1)
            """,
            (ip, blocked_at, past),
        )

    assert client.get("/blocklist").json() == []
    resp = client.post("/predict", json=samples["normal"])
    assert resp.status_code == 200
    assert resp.json()["action"] == "allowed"


def test_predict_rejects_invalid_ips_and_accepts_ipv6(
    client: TestClient, samples: dict
) -> None:
    """PredictRequest enforces valid IPv4/IPv6 src_ip and dst_ip addresses."""
    for bad_src, bad_dst in [
        ("not-an-ip", "10.0.1.10"),
        ("10.0.0.999", "10.0.1.10"),
        ("10.0.0.10", "bad host"),
        ("   ", "10.0.1.10"),
    ]:
        bad_payload = json.loads(json.dumps(samples["normal"]))
        bad_payload["src_ip"] = bad_src
        bad_payload["dst_ip"] = bad_dst
        assert client.post("/predict", json=bad_payload).status_code == 422

    ipv6_payload = json.loads(json.dumps(samples["normal"]))
    ipv6_payload["src_ip"] = "2001:0db8::1"
    ipv6_payload["dst_ip"] = "fd00::10"
    ok_resp = client.post("/predict", json=ipv6_payload)
    assert ok_resp.status_code == 200


def test_predict_rejects_nan_and_infinite_feature_values(
    client: TestClient, samples: dict
) -> None:
    """FlowFeatures rejects NaN, Infinity, and -Infinity numeric payloads with HTTP 422."""
    for token in ("NaN", "Infinity", "-Infinity"):
        payload = json.loads(json.dumps(samples["normal"]))
        raw = json.dumps(payload).replace('"duration": 2', f'"duration": {token}', 1)
        resp = client.post(
            "/predict", content=raw, headers={"Content-Type": "application/json"}
        )
        assert resp.status_code == 422

    from pydantic import ValidationError
    from backend.schemas import FlowFeatures

    with pytest.raises(ValidationError):
        FlowFeatures(**{**samples["normal"]["features"], "src_bytes": float("nan")})
    with pytest.raises(ValidationError):
        FlowFeatures(**{**samples["normal"]["features"], "dst_bytes": float("inf")})


def test_validation_422_response_does_not_echo_submitted_inputs(
    client: TestClient, samples: dict
) -> None:
    """HTTP 422 errors keep type/loc/msg without leaking submitted input payloads."""
    sentinel_ip = "secret_token_do_not_echo_123"
    bad_ip_payload = json.loads(json.dumps(samples["normal"]))
    bad_ip_payload["src_ip"] = sentinel_ip
    resp1 = client.post("/predict", json=bad_ip_payload)
    assert resp1.status_code == 422
    assert sentinel_ip not in resp1.text
    detail1 = resp1.json()["detail"]
    assert len(detail1) == 1
    assert detail1[0]["loc"] == ["body", "src_ip"]
    assert "input" not in detail1[0]
    assert "ctx" not in detail1[0]
    assert "msg" in detail1[0] and "type" in detail1[0]

    sentinel_num = "secret_num_do_not_echo_456"
    bad_num_payload = json.loads(json.dumps(samples["normal"]))
    bad_num_payload["features"]["duration"] = sentinel_num
    resp2 = client.post("/predict", json=bad_num_payload)
    assert resp2.status_code == 422
    assert sentinel_num not in resp2.text
    detail2 = resp2.json()["detail"]
    assert detail2[0]["loc"] == ["body", "features", "duration"]
    assert "input" not in detail2[0]
