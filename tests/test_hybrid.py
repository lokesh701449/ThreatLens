"""Unit and integration tests for ThreatLens hybrid RF + Autoencoder detection."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys

from fastapi.testclient import TestClient
import numpy as np
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend import db  # noqa: E402
from backend.hybrid import ANOMALY_ALERT_TYPE, evaluate_hybrid  # noqa: E402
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

    temp_db = tmp_path / "test_hybrid.db"
    monkeypatch.setenv("DB_PATH", str(temp_db))

    with TestClient(app) as test_client:
        ensure_user_and_login(test_client)
        yield test_client


def test_evaluate_hybrid_decision_matrix() -> None:
    """Verify all four hybrid decision outcomes and blocking invariants."""
    # 1. Normal + Normal
    d_norm = evaluate_hybrid("Normal", 0.99, 0.02, False, ae_threshold=0.21)
    assert d_norm.predicted_class == "Normal"
    assert d_norm.action == "allowed"
    assert d_norm.detection_status == "Normal"
    assert d_norm.detection_source == "none"
    assert d_norm.create_alert is False

    # 2. Normal + Anomalous (never auto-blocks)
    d_anom = evaluate_hybrid("Normal", 0.98, 0.65, True, ae_threshold=0.21)
    assert d_anom.predicted_class == "Normal"
    assert d_anom.is_attack is False
    assert d_anom.is_anomalous is True
    assert d_anom.action == "flagged"
    assert d_anom.severity == "medium"
    assert d_anom.detection_status == "Suspicious anomaly — flag for investigation"
    assert d_anom.detection_source == "Autoencoder"
    assert d_anom.create_alert is True

    # 3. Attack + Normal (RF policy unchanged)
    d_rf = evaluate_hybrid("DoS", 0.85, 0.05, False, ae_threshold=0.21)
    assert d_rf.predicted_class == "DoS"
    assert d_rf.action == "flagged"
    assert d_rf.severity == "high"
    assert d_rf.detection_status == "Attack detected by classifier"
    assert d_rf.detection_source == "Random Forest"
    assert d_rf.create_alert is True

    # 4. Attack + Anomalous (must NOT boost flagged -> blocked)
    d_both_flagged = evaluate_hybrid("DoS", 0.85, 0.75, True, ae_threshold=0.21)
    assert d_both_flagged.action == "flagged"
    assert d_both_flagged.severity == "high"
    assert d_both_flagged.detection_status == (
        "Attack detected with additional anomaly evidence"
    )
    assert d_both_flagged.detection_source == "Both"

    # High-confidence Attack + Anomalous still blocks via RF threshold
    d_both_blocked = evaluate_hybrid("U2R", 0.97, 0.80, True, ae_threshold=0.21)
    assert d_both_blocked.action == "blocked"
    assert d_both_blocked.severity == "critical"
    assert d_both_blocked.detection_source == "Both"


def test_normal_flow_both_models(client: TestClient, samples: dict) -> None:
    """Normal sample is Normal in both RF and Autoencoder with no alert or block."""
    resp = client.post("/predict", json=samples["normal"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["label"] == "Normal"
    assert body["predicted_class"] == "Normal"
    assert body["is_attack"] is False
    assert body["is_anomalous"] is False
    assert body["anomaly_score"] is not None
    assert body["detection_status"] == "Normal"
    assert body["detection_source"] == "none"
    assert body["action"] == "allowed"
    assert client.get("/alerts").json() == []


def test_attack_detected_by_both_models(client: TestClient, samples: dict) -> None:
    """DoS sample is detected by RF and Autoencoder and auto-blocked via RF policy."""
    resp = client.post("/predict", json=samples["dos"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["label"] == "DoS"
    assert body["predicted_class"] == "DoS"
    assert body["is_attack"] is True
    assert body["is_anomalous"] is True
    assert body["anomaly_score"] > 0.210598
    assert body["detection_status"] == "Attack detected with additional anomaly evidence"
    assert body["detection_source"] == "Both"
    assert body["severity"] == "high"
    assert body["action"] == "blocked"

    alerts = client.get("/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["detection_source"] == "Both"
    assert alerts[0]["anomaly_score"] == body["anomaly_score"]

    hs = client.get("/hybrid-status").json()
    assert hs["rf_model_loaded"] is True
    assert hs["ae_model_loaded"] is True
    assert hs["hybrid_both_detected"] == 1


def test_attack_detected_by_rf_only(
    client: TestClient, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When Autoencoder considers an RF attack normal, RF classification still governs."""
    monkeypatch.setattr("backend.main.score_autoencoder", lambda bundle, df: (0.04, False))
    resp = client.post("/predict", json=samples["dos"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["predicted_class"] == "DoS"
    assert body["is_anomalous"] is False
    assert body["anomaly_score"] == 0.04
    assert body["detection_status"] == "Attack detected by classifier"
    assert body["detection_source"] == "Random Forest"
    assert body["action"] == "blocked"


def test_normal_classification_but_ae_anomaly_never_blocks(
    client: TestClient, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Autoencoder anomaly on RF-Normal flow flags for investigation but never blocks."""
    monkeypatch.setattr("backend.main.score_autoencoder", lambda bundle, df: (0.95, True))
    resp = client.post("/predict", json=samples["normal"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["predicted_class"] == "Normal"
    assert body["is_attack"] is False
    assert body["is_anomalous"] is True
    assert body["anomaly_score"] == 0.95
    assert body["action"] == "flagged"
    assert body["severity"] == "medium"
    assert body["detection_status"] == "Suspicious anomaly — flag for investigation"
    assert body["detection_source"] == "Autoencoder"

    # Autoencoder alone must NEVER create an automatic block.
    assert client.get("/blocklist").json() == []

    # Alert is created for analyst investigation without inflating RF attack stats.
    alerts = client.get("/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["attack_type"] == ANOMALY_ALERT_TYPE
    assert alerts[0]["detection_source"] == "Autoencoder"

    stats = client.get("/stats").json()
    assert stats["total_attacks"] == 0

    hs = client.get("/hybrid-status").json()
    assert hs["unconfirmed_anomalies"] == 1
    assert hs["ae_anomalies_detected"] == 1


def test_ae_does_not_upgrade_rf_flagged_to_blocked(
    client: TestClient, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserves BLOCK_THRESHOLD (0.95): mid-confidence RF + AE anomaly stays flagged."""
    classes = list(app.state.model.classes_)
    dos_idx = classes.index("DoS")
    norm_idx = classes.index("Normal")
    fake_probs = np.zeros((1, len(classes)), dtype=float)
    fake_probs[0, dos_idx] = 0.85
    fake_probs[0, norm_idx] = 0.15

    monkeypatch.setattr(app.state.model, "predict_proba", lambda df: fake_probs)
    monkeypatch.setattr("backend.main.score_autoencoder", lambda bundle, df: (0.99, True))

    resp = client.post("/predict", json=samples["dos"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["predicted_class"] == "DoS"
    assert body["action"] == "flagged"
    assert body["detection_source"] == "Both"
    assert client.get("/blocklist").json() == []


def test_missing_autoencoder_artifact_graceful_fallback(
    tmp_path: Path, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing Autoencoder weights degrade cleanly to RF-only without crashing API."""
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact not found at {model_path}")

    monkeypatch.setenv("DB_PATH", str(tmp_path / "missing_ae.db"))
    monkeypatch.setenv("AE_MODEL_PATH", str(tmp_path / "does_not_exist.pt"))

    with TestClient(app) as tc:
        ensure_user_and_login(tc)
        assert tc.get("/health").json() == {"status": "ok", "model_loaded": True}
        hs = tc.get("/hybrid-status").json()
        assert hs["rf_model_loaded"] is True
        assert hs["ae_model_loaded"] is False

        resp = tc.post("/predict", json=samples["normal"])
        assert resp.status_code == 200
        body = resp.json()
        assert body["predicted_class"] == "Normal"
        assert body["anomaly_score"] is None
        assert body["is_anomalous"] is False
        assert "Autoencoder unavailable" in body["detection_reason"]


def test_invalid_input_and_inference_failures(
    client: TestClient, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify HTTP 422 on invalid input, HTTP 500 on RF failure, and safe AE fallback."""
    bad = json.loads(json.dumps(samples["normal"]))
    bad["features"]["duration"] = "not-a-number"
    assert client.post("/predict", json=bad).status_code == 422

    # AE failure falls back cleanly to RF without aborting request.
    def boom_ae(*args, **kwargs):
        raise RuntimeError("corrupted tensor")

    monkeypatch.setattr("backend.main.score_autoencoder", boom_ae)
    ae_fail_resp = client.post("/predict", json=samples["dos"])
    assert ae_fail_resp.status_code == 200
    assert ae_fail_resp.json()["predicted_class"] == "DoS"
    assert ae_fail_resp.json()["anomaly_score"] is None
    assert "Autoencoder inference failed" in ae_fail_resp.json()["detection_reason"]

    # RF inference failure returns HTTP 500 cleanly without partial flow inserts.
    before_flows = client.get("/stats").json()["total_flows"]

    def boom_rf(*args, **kwargs):
        raise RuntimeError("rf failure")

    monkeypatch.setattr(app.state.model, "predict_proba", boom_rf)
    rf_fail_resp = client.post("/predict", json=samples["normal"])
    assert rf_fail_resp.status_code == 500
    assert client.get("/stats").json()["total_flows"] == before_flows


def test_migration_preserves_existing_sqlite_rows(
    tmp_path: Path, samples: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Legacy SQLite tables migrate cleanly without losing historical rows."""
    legacy_db = tmp_path / "legacy_netguard.db"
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
            INSERT INTO flows VALUES (
                1, '2026-12-04T10:00:00Z', '203.0.113.99', '10.0.1.10',
                'tcp', 'http', 'DoS', 0.99, 'blocked', 5.0
            );
            INSERT INTO alerts VALUES (
                1, 1, '2026-12-04T10:00:00Z', '203.0.113.99',
                'DoS', 0.99, 'high', 'new'
            );
            """
        )

    monkeypatch.setenv("DB_PATH", str(legacy_db))
    with TestClient(app) as tc:
        ensure_user_and_login(tc)
        stats = tc.get("/stats").json()
        assert stats["total_flows"] == 1
        assert stats["total_attacks"] == 1

        alerts_before = tc.get("/alerts").json()
        assert len(alerts_before) == 1
        assert alerts_before[0]["src_ip"] == "203.0.113.99"
        assert alerts_before[0]["anomaly_score"] is None

        # Write a new hybrid flow alongside preserved legacy row.
        assert tc.post("/predict", json=samples["normal"]).status_code == 200
        assert tc.get("/stats").json()["total_flows"] == 2
        assert len(tc.get("/alerts").json()) == 1
