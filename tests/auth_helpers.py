"""Shared test authentication helper using real Argon2id + cookie session + CSRF."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend import auth, db


def ensure_user_and_login(
    client: TestClient,
    *,
    username: str = "admin",
    password: str = "ThreatLensTestAdmin#2026",
    role: auth.UserRole = "ADMIN",
) -> dict:
    """Create the user if absent, authenticate via POST /auth/login, and set CSRF header."""
    normalized = auth.normalize_username(username)
    if db.get_user_for_login(normalized) is None:
        db.create_user(
            username=normalized,
            password_hash=auth.hash_password(password),
            role=role,
        )
    resp = client.post(
        "/auth/login",
        json={"username": normalized, "password": password},
    )
    assert resp.status_code == 200, f"Test login failed: {resp.status_code} {resp.text}"
    body = resp.json()
    client.headers["X-CSRF-Token"] = body["csrf_token"]
    return body["user"]
