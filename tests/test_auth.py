"""Tests for Phase 4: ThreatLens Authentication, Sessions, CSRF, RBAC, and Migrations."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import sqlite3
import sys

from fastapi.testclient import TestClient
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend import auth, bootstrap_admin, db  # noqa: E402
from backend.main import app, get_model_path  # noqa: E402


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")
    db_file = tmp_path / "auth_test.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.delenv("THREATLENS_BOOTSTRAP_TOKEN", raising=False)
    monkeypatch.delenv("THREATLENS_COOKIE_SECURE", raising=False)
    return db_file


def _seed_alert(src_ip: str = "203.0.113.44", attack_type: str = "DoS") -> int:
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
        latency_ms=4.1,
    )
    return db.record_alert(
        flow_id=flow_id,
        ts=ts,
        src_ip=src_ip,
        attack_type=attack_type,
        confidence=0.92,
        severity="high",
    )


def _bootstrap_admin_direct(
    username: str = "secadmin",
    password: str = "SuperStrongAdmin#2026",
) -> dict:
    db.init_db()
    return db.bootstrap_first_admin(
        username=auth.normalize_username(username),
        password_hash=auth.hash_password(password),
    )


def test_unauthenticated_access_blocked_on_protected_routes(isolated_env: Path) -> None:
    """Public probes succeed while all operational, write, approval, and notification endpoints require login."""
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        boot = client.get("/auth/bootstrap-status")
        assert boot.status_code == 200
        assert boot.json() == {"bootstrap_required": True, "api_bootstrap_enabled": False}

        for method, path in [
            ("GET", "/auth/me"),
            ("GET", "/auth/users"),
            ("GET", "/stats"),
            ("GET", "/alerts"),
            ("GET", "/blocklist"),
            ("GET", "/traffic-controls"),
            ("GET", "/hybrid-status"),
            ("GET", "/approvals"),
            ("GET", "/notifications"),
            ("GET", "/notifications/unread-count"),
            ("GET", "/ai/status"),
            ("POST", "/predict"),
            ("POST", "/approvals"),
            ("POST", "/blocklist"),
            ("POST", "/traffic-controls"),
            ("POST", "/reset"),
            ("POST", "/auth/users"),
        ]:
            resp = client.request(method, path)
            assert resp.status_code == 401, f"Expected 401 for {method} {path}, got {resp.status_code}"


def test_controlled_bootstrap_cli_and_api_token_and_password_hashing(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bootstrap rejects unconfigured or wrong tokens, uses Argon2id, and prevents second bootstrap."""
    monkeypatch.setenv("THREATLENS_BOOTSTRAP_TOKEN", "one-time-setup-token-99")
    with TestClient(app) as client:
        status_resp = client.get("/auth/bootstrap-status").json()
        assert status_resp == {"bootstrap_required": True, "api_bootstrap_enabled": True}

        # Wrong token -> 403
        bad_tok = client.post(
            "/auth/bootstrap",
            json={
                "bootstrap_token": "wrong-token",
                "username": "rootadmin",
                "password": "ValidPassword#2026",
            },
        )
        assert bad_tok.status_code == 403

        # Short password -> 422 sanitized (no password echo)
        short_pw = client.post(
            "/auth/bootstrap",
            json={
                "bootstrap_token": "one-time-setup-token-99",
                "username": "rootadmin",
                "password": "tiny-pw-xyz",
            },
        )
        assert short_pw.status_code == 422
        assert "tiny-pw-xyz" not in short_pw.text

        # Valid bootstrap -> 201 + Argon2id hash stored + cookies set + no hash leaked
        ok = client.post(
            "/auth/bootstrap",
            json={
                "bootstrap_token": "one-time-setup-token-99",
                "username": "RootAdmin",
                "password": "ValidAdminPassword#2026",
            },
        )
        assert ok.status_code == 201
        body = ok.json()
        assert body["user"]["username"] == "rootadmin"
        assert body["user"]["role"] == "ADMIN"
        assert "password_hash" not in ok.text
        assert "ValidAdminPassword#2026" not in ok.text
        assert "threatlens_session" in ok.cookies
        assert "threatlens_csrf" in ok.cookies

        # Stored DB password must be Argon2id, never plaintext
        raw_user = db.get_user_for_login("rootadmin")
        assert raw_user is not None
        assert raw_user["password_hash"].startswith("$argon2id$")
        assert raw_user["password_hash"] != "ValidAdminPassword#2026"
        assert auth.verify_password(raw_user["password_hash"], "ValidAdminPassword#2026") == (True, False)
        assert auth.verify_password(raw_user["password_hash"], "WrongPassword#2026")[0] is False

        # Second bootstrap attempt blocked -> 409
        second = client.post(
            "/auth/bootstrap",
            json={
                "bootstrap_token": "one-time-setup-token-99",
                "username": "attackeradmin",
                "password": "AnotherPassword#2026",
            },
        )
        assert second.status_code == 409

    # CLI bootstrap refuses when users already exist
    assert (
        bootstrap_admin.main(
            ["--username", "cliadmin", "--password", "CliStrongPass#2026"]
        )
        == 1
    )


def test_login_rate_limiting_cookie_flags_logout_and_expiration(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify generic login errors, rate limiting, HttpOnly/Secure flags, logout invalidation, and TTL expiry."""
    monkeypatch.setenv("THREATLENS_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("THREATLENS_LOGIN_WINDOW_SECONDS", "300")
    monkeypatch.setenv("THREATLENS_SESSION_TTL_MINUTES", "60")
    _bootstrap_admin_direct("secadmin", "SuperStrongAdmin#2026")

    with TestClient(app) as client:
        # Non-existent user vs wrong password produce identical generic 401
        r_missing = client.post(
            "/auth/login",
            json={"username": "doesnotexist", "password": "SomeRandomPassword#123"},
        )
        r_wrong = client.post(
            "/auth/login",
            json={"username": "secadmin", "password": "WrongPasswordAttempt#1"},
        )
        assert r_missing.status_code == 401
        assert r_wrong.status_code == 401
        assert r_missing.json()["detail"] == r_wrong.json()["detail"] == "Invalid username or password."

        # Two more wrong attempts for secadmin -> reaches 3 failures -> 429 lockout
        for _ in range(2):
            assert (
                client.post(
                    "/auth/login",
                    json={"username": "secadmin", "password": "WrongPasswordAttempt#2"},
                ).status_code
                == 401
            )

        locked = client.post(
            "/auth/login",
            json={"username": "secadmin", "password": "SuperStrongAdmin#2026"},
        )
        assert locked.status_code == 429
        assert "Retry-After" in locked.headers

    # Fresh account verifies HttpOnly, SameSite=lax, optional Secure flag, CSRF, and logout revocation
    db.create_user(
        username="opsadmin",
        password_hash=auth.hash_password("OpsAdminPassword#2026"),
        role="ADMIN",
    )

    # HTTPS / TLS-proxy mode sets Secure on Set-Cookie
    with TestClient(app, base_url="https://testserver") as tls_client:
        tls_login = tls_client.post(
            "/auth/login",
            json={"username": "opsadmin", "password": "OpsAdminPassword#2026"},
        )
        assert tls_login.status_code == 200
        set_cookies = tls_login.headers.get_list("set-cookie")
        session_cookie_hdr = next(h for h in set_cookies if h.startswith("threatlens_session="))
        csrf_cookie_hdr = next(h for h in set_cookies if h.startswith("threatlens_csrf="))
        assert "HttpOnly" in session_cookie_hdr
        assert "Secure" in session_cookie_hdr
        assert "SameSite=lax" in session_cookie_hdr.lower() or "samesite=lax" in session_cookie_hdr.lower()
        assert "HttpOnly" not in csrf_cookie_hdr
        assert "Secure" in csrf_cookie_hdr

    with TestClient(app) as client:
        login = client.post(
            "/auth/login",
            json={"username": "opsadmin", "password": "OpsAdminPassword#2026"},
        )
        assert login.status_code == 200
        raw_session_cookie = client.cookies.get("threatlens_session")
        csrf_token = login.json()["csrf_token"]
        assert raw_session_cookie

        assert client.get("/auth/me").status_code == 200

        # Active logout without CSRF must be blocked (403)
        assert client.post("/auth/logout").status_code == 403

        # Logout with valid CSRF revokes server session and clears cookies
        logout = client.post("/auth/logout", headers={"X-CSRF-Token": csrf_token})
        assert logout.status_code == 200
        assert client.get("/auth/me").status_code == 401

        # Replaying old session cookie stays rejected (401)
        with TestClient(app) as replay_client:
            replay_client.cookies.set("threatlens_session", raw_session_cookie)
            assert replay_client.get("/auth/me").status_code == 401

        # Expired server session is rejected (401)
        login2 = client.post(
            "/auth/login",
            json={"username": "opsadmin", "password": "OpsAdminPassword#2026"},
        )
        assert login2.status_code == 200
        raw_token_2 = client.cookies.get("threatlens_session")
        assert raw_token_2 is not None
        token_hash_2 = auth.hash_session_token(raw_token_2)
        past_iso = db.to_iso(db.utc_now() - timedelta(minutes=5))
        with db.get_connection() as conn:
            conn.execute(
                "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
                (past_iso, token_hash_2),
            )
        assert client.get("/auth/me").status_code == 401


def test_csrf_protection_admin_vs_analyst_rbac_escalation_and_audit_identity(
    isolated_env: Path,
) -> None:
    """Verify RBAC separation, CSRF enforcement, role escalation refusal, session invalidation, and audit identity."""
    admin_user = _bootstrap_admin_direct("secadmin", "SuperStrongAdmin#2026")
    alert_id = _seed_alert("203.0.113.99")

    with TestClient(app) as admin_client:
        login_res = admin_client.post(
            "/auth/login",
            json={"username": "secadmin", "password": "SuperStrongAdmin#2026"},
        )
        assert login_res.status_code == 200
        admin_csrf = login_res.json()["csrf_token"]

        # State-changing request without CSRF fails -> 403
        no_csrf = admin_client.post(
            "/auth/users",
            json={
                "username": "alice_soc",
                "password": "AnalystPassword#2026",
                "role": "ANALYST",
            },
        )
        assert no_csrf.status_code == 403

        # Wrong CSRF fails -> 403
        bad_csrf = admin_client.post(
            "/auth/users",
            headers={"X-CSRF-Token": "forged-token"},
            json={
                "username": "alice_soc",
                "password": "AnalystPassword#2026",
                "role": "ANALYST",
            },
        )
        assert bad_csrf.status_code == 403

        # Admin creates ANALYST account
        created_analyst = admin_client.post(
            "/auth/users",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "username": "alice_soc",
                "password": "AnalystPassword#2026",
                "role": "ANALYST",
            },
        )
        assert created_analyst.status_code == 201
        analyst_user = created_analyst.json()
        assert analyst_user["username"] == "alice_soc"
        assert analyst_user["role"] == "ANALYST"
        assert "password_hash" not in created_analyst.text

        # Admin cannot demote or deactivate themselves (409)
        self_demote = admin_client.patch(
            f"/auth/users/{admin_user['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={"role": "ANALYST"},
        )
        assert self_demote.status_code == 409

    # ANALYST session checks
    with TestClient(app) as analyst_client:
        a_login = analyst_client.post(
            "/auth/login",
            json={"username": "alice_soc", "password": "AnalystPassword#2026"},
        )
        assert a_login.status_code == 200
        analyst_csrf = a_login.json()["csrf_token"]
        analyst_headers = {"X-CSRF-Token": analyst_csrf}

        # Analyst CAN view alerts, approvals, notifications, traffic controls (read-only)
        assert analyst_client.get("/alerts").status_code == 200
        assert analyst_client.get("/approvals").status_code == 200
        assert analyst_client.get("/notifications").status_code == 200
        assert analyst_client.get("/traffic-controls").status_code == 200

        # Analyst CANNOT manage users or escalate role (403)
        assert analyst_client.get("/auth/users").status_code == 403
        assert (
            analyst_client.post(
                "/auth/users",
                headers=analyst_headers,
                json={"username": "rogue", "password": "RoguePassword#2026", "role": "ADMIN"},
            ).status_code
            == 403
        )
        assert (
            analyst_client.patch(
                f"/auth/users/{analyst_user['id']}",
                headers=analyst_headers,
                json={"role": "ADMIN"},
            ).status_code
            == 403
        )

        # Analyst CANNOT mutate blocklist, traffic-controls, or reset (403)
        assert (
            analyst_client.post(
                "/blocklist",
                headers=analyst_headers,
                json={"ip": "198.51.100.1", "reason": "test", "minutes": 15},
            ).status_code
            == 403
        )
        assert analyst_client.delete("/blocklist/198.51.100.1", headers=analyst_headers).status_code == 403
        assert (
            analyst_client.post(
                "/traffic-controls",
                headers=analyst_headers,
                json={"ip": "198.51.100.1", "policy_type": "allowlist", "reason": "self allow", "minutes": 15},
            ).status_code
            == 403
        )
        assert (
            analyst_client.delete(
                "/traffic-controls/allowlist/198.51.100.1", headers=analyst_headers
            ).status_code
            == 403
        )
        assert analyst_client.post("/reset", headers=analyst_headers).status_code == 403

        # Analyst CAN create & approve an approval request -> audit stores actual user_id and username
        req = analyst_client.post(
            "/approvals",
            headers=analyst_headers,
            json={"alert_id": alert_id, "proposed_action": "BLOCK", "note": "Need block"},
        )
        assert req.status_code == 201
        approval_id = req.json()["id"]
        assert req.json()["requested_by"] == "alice_soc"
        assert req.json()["requested_by_user_id"] == analyst_user["id"]

        approved = analyst_client.post(
            f"/approvals/{approval_id}/approve",
            headers=analyst_headers,
            json={"reviewer_note": "Confirmed DoS burst"},
        )
        assert approved.status_code == 200
        abody = approved.json()
        assert abody["reviewed_by"] == "alice_soc"
        assert abody["reviewed_by_user_id"] == analyst_user["id"]
        assert [e["event_type"] for e in abody["audit_history"]] == [
            "CREATED",
            "APPROVED",
            "EXECUTED",
        ]
        assert [e["actor"] for e in abody["audit_history"]] == [
            "alice_soc",
            "alice_soc",
            "alice_soc",
        ]
        assert [e["actor_user_id"] for e in abody["audit_history"]] == [
            analyst_user["id"],
            analyst_user["id"],
            analyst_user["id"],
        ]
        assert [e["actor_username"] for e in abody["audit_history"]] == [
            "alice_soc",
            "alice_soc",
            "alice_soc",
        ]

        # When admin deactivates analyst, analyst's active session is invalidated immediately
        with TestClient(app) as admin_client2:
            l2 = admin_client2.post(
                "/auth/login",
                json={"username": "secadmin", "password": "SuperStrongAdmin#2026"},
            ).json()
            deact = admin_client2.patch(
                f"/auth/users/{analyst_user['id']}",
                headers={"X-CSRF-Token": l2["csrf_token"]},
                json={"is_active": False},
            )
            assert deact.status_code == 200
            assert deact.json()["is_active"] is False

        assert analyst_client.get("/auth/me").status_code == 401
        assert (
            analyst_client.post(
                "/auth/login",
                json={"username": "alice_soc", "password": "AnalystPassword#2026"},
            ).status_code
            == 401
        )


def test_legacy_database_migration_preserves_approval_audit_and_auth_persists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Migrating a pre-Phase-4 DB with append-only audit triggers preserves history untouched."""
    model_path = get_model_path()
    if not model_path.exists():
        pytest.skip(f"Model artifact missing at {model_path}")

    legacy_db = tmp_path / "legacy_pre_auth.db"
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
            CREATE TABLE approval_audit_history (
                id INTEGER PRIMARY KEY, approval_id INTEGER NOT NULL, event_type TEXT NOT NULL,
                previous_status TEXT, new_status TEXT NOT NULL, actor TEXT NOT NULL,
                note TEXT, created_at TEXT NOT NULL
            );
            CREATE TRIGGER trg_approval_audit_no_update
            BEFORE UPDATE ON approval_audit_history
            BEGIN SELECT RAISE(ABORT, 'append-only'); END;
            CREATE TRIGGER trg_approval_audit_no_delete
            BEFORE DELETE ON approval_audit_history
            BEGIN SELECT RAISE(ABORT, 'append-only'); END;

            INSERT INTO alerts (id, flow_id, ts, src_ip, attack_type, confidence, severity, status)
            VALUES (7, 1, '2026-12-01T00:00:00Z', '198.51.100.70', 'DoS', 0.94, 'high', 'new');
            INSERT INTO approval_requests (
                id, alert_id, source_ip, proposed_action, status, requested_at, reviewed_at, reviewed_by, reviewer_note
            ) VALUES (
                3, 7, '198.51.100.70', 'BLOCK', 'APPROVED', '2026-12-01T00:01:00Z', '2026-12-01T00:02:00Z', 'admin', 'Legacy approval'
            );
            INSERT INTO approval_audit_history (
                id, approval_id, event_type, previous_status, new_status, actor, note, created_at
            ) VALUES
                (1, 3, 'CREATED', NULL, 'PENDING', 'admin', 'Legacy create', '2026-12-01T00:01:00Z'),
                (2, 3, 'APPROVED', 'PENDING', 'APPROVED', 'admin', 'Legacy approval', '2026-12-01T00:02:00Z');
            """
        )

    monkeypatch.setenv("DB_PATH", str(legacy_db))
    assert (
        bootstrap_admin.main(
            ["--username", "migrated_admin", "--password", "MigratedAdminPass#2026"]
        )
        == 0
    )

    with TestClient(app) as client_one:
        login = client_one.post(
            "/auth/login",
            json={"username": "migrated_admin", "password": "MigratedAdminPass#2026"},
        )
        assert login.status_code == 200

        # Historical approval + audit records remain intact with nullable user_id columns
        detail = client_one.get("/approvals/3")
        assert detail.status_code == 200
        dbody = detail.json()
        assert dbody["reviewed_by"] == "admin"
        assert dbody["reviewed_by_user_id"] is None
        assert [a["actor"] for a in dbody["audit_history"]] == ["admin", "admin"]
        assert [a["actor_user_id"] for a in dbody["audit_history"]] == [None, None]

    # Simulated restart preserves user credentials and session state
    with TestClient(app) as client_two:
        login2 = client_two.post(
            "/auth/login",
            json={"username": "migrated_admin", "password": "MigratedAdminPass#2026"},
        )
        assert login2.status_code == 200
        assert client_two.get("/auth/me").json()["user"]["username"] == "migrated_admin"
