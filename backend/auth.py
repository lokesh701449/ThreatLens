"""Authentication, Argon2id password hashing, server-side sessions, CSRF, and RBAC dependencies."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
import re
import secrets
from typing import Literal

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response

from backend import db

UserRole = Literal["ADMIN", "ANALYST"]

SESSION_COOKIE_NAME = "threatlens_session"
CSRF_COOKIE_NAME = "threatlens_csrf"
CSRF_HEADER_NAME = "x-csrf-token"

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
_PASSWORD_HASHER = PasswordHasher()


@dataclass(frozen=True)
class AuthenticatedSession:
    """Server-verified session identity attached to authenticated FastAPI requests."""

    session_id: int
    user_id: int
    username: str
    role: UserRole
    csrf_token: str
    expires_at: str


def normalize_username(raw: str) -> str:
    """Validate and normalize a username to lowercase canonical form."""
    cleaned = raw.strip().lower()
    if not _USERNAME_RE.match(cleaned):
        raise ValueError(
            "Username must be 3-32 characters using letters, digits, '.', '_', or '-'."
        )
    return cleaned


def validate_password_policy(password: str, username: str | None = None) -> str:
    """Enforce baseline password length and hygiene rules without truncation."""
    if not password or password.strip() == "":
        raise ValueError("Password must not be empty.")
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if username and password.strip().lower() == username.strip().lower():
        raise ValueError("Password must not match username.")
    return password


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id with per-hash random salt."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(stored_hash: str, password: str) -> tuple[bool, bool]:
    """Verify password against Argon2id hash; returns (is_valid, needs_rehash)."""
    try:
        valid = _PASSWORD_HASHER.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False, False
    if not valid:
        return False, False
    return True, _PASSWORD_HASHER.check_needs_rehash(stored_hash)


def hash_session_token(raw_token: str) -> str:
    """Hash a raw session cookie token using SHA-256 before SQLite lookup/storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_credentials() -> tuple[str, str, str]:
    """Generate (raw_session_token, token_hash, csrf_token) using CSPRNG."""
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    return raw_token, hash_session_token(raw_token), csrf_token


def get_session_ttl_minutes() -> int:
    """Return configured session TTL in minutes (default 480 minutes / 8 hours)."""
    raw = os.getenv("THREATLENS_SESSION_TTL_MINUTES", "480").strip()
    try:
        parsed = int(raw)
    except ValueError:
        parsed = 480
    return max(1, min(parsed, 43200))


def get_login_rate_limit() -> tuple[int, int]:
    """Return (max_failed_attempts, window_seconds) from environment configuration."""
    raw_attempts = os.getenv("THREATLENS_LOGIN_MAX_ATTEMPTS", "5").strip()
    raw_window = os.getenv("THREATLENS_LOGIN_WINDOW_SECONDS", "300").strip()
    try:
        max_attempts = max(1, min(int(raw_attempts), 50))
    except ValueError:
        max_attempts = 5
    try:
        window_seconds = max(10, min(int(raw_window), 86400))
    except ValueError:
        window_seconds = 300
    return max_attempts, window_seconds


def get_bootstrap_token() -> str | None:
    """Return configured one-time API bootstrap token, or None if disabled."""
    raw = os.getenv("THREATLENS_BOOTSTRAP_TOKEN", "").strip()
    return raw or None


def get_cookie_secure(request: Request) -> bool:
    """Determine whether auth cookies must carry the Secure attribute."""
    mode = os.getenv("THREATLENS_COOKIE_SECURE", "auto").strip().lower()
    if mode in {"true", "1", "yes"}:
        return True
    if mode in {"false", "0", "no"}:
        return False
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or forwarded_proto == "https"


def extract_client_ip(request: Request) -> str:
    """Return peer IP from connection socket without trusting arbitrary spoofed headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def set_auth_cookies(
    response: Response,
    request: Request,
    *,
    raw_token: str,
    csrf_token: str,
    max_age_seconds: int,
) -> None:
    """Attach HttpOnly session cookie and SameSite CSRF cookie to response."""
    secure = get_cookie_secure(request)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=max_age_seconds,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age_seconds,
        httponly=False,
        samesite="lax",
        secure=secure,
        path="/",
    )


def clear_auth_cookies(response: Response, request: Request) -> None:
    """Expire both session and CSRF cookies cleanly on logout or invalidation."""
    secure = get_cookie_secure(request)
    for name in (SESSION_COOKIE_NAME, CSRF_COOKIE_NAME):
        response.delete_cookie(
            key=name,
            path="/",
            httponly=(name == SESSION_COOKIE_NAME),
            samesite="lax",
            secure=secure,
        )


def verify_csrf_for_session(request: Request, session_csrf_token: str) -> None:
    """Enforce synchronizer + double-submit CSRF checks on state-changing requests."""
    if request.method.upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    header_token = (request.headers.get(CSRF_HEADER_NAME) or "").strip()
    cookie_token = (request.cookies.get(CSRF_COOKIE_NAME) or "").strip()
    if (
        not header_token
        or not cookie_token
        or not hmac.compare_digest(header_token, session_csrf_token)
        or not hmac.compare_digest(cookie_token, header_token)
    ):
        raise HTTPException(
            status_code=403,
            detail="Missing or invalid CSRF token.",
        )


def get_authenticated_session(request: Request) -> AuthenticatedSession:
    """Resolve and validate the server-side session from the HttpOnly session cookie."""
    raw_token = (request.cookies.get(SESSION_COOKIE_NAME) or "").strip()
    if not raw_token:
        raise HTTPException(status_code=401, detail="Authentication required.")

    session_row = db.get_valid_session_by_token_hash(hash_session_token(raw_token))
    if session_row is None:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")

    verify_csrf_for_session(request, str(session_row["csrf_token"]))

    return AuthenticatedSession(
        session_id=int(session_row["session_id"]),
        user_id=int(session_row["user_id"]),
        username=str(session_row["username"]),
        role=session_row["role"],  # type: ignore[arg-type]
        csrf_token=str(session_row["csrf_token"]),
        expires_at=str(session_row["expires_at"]),
    )


def require_authenticated_user(
    session: AuthenticatedSession = Depends(get_authenticated_session),
) -> AuthenticatedSession:
    """Require any active authenticated ADMIN or ANALYST session."""
    return session


def require_admin_user(
    session: AuthenticatedSession = Depends(get_authenticated_session),
) -> AuthenticatedSession:
    """Require an active authenticated ADMIN session; returns HTTP 403 for non-admins."""
    if session.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Administrator privileges required.")
    return session
