"""FastAPI backend serving hybrid Random Forest + Autoencoder NSL-KDD detection."""

from collections.abc import Sequence
from contextlib import asynccontextmanager
import hmac
import os
from pathlib import Path
import time
from typing import Any, Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import joblib
import numpy as np
import pandas as pd

from backend import auth, db, firewall
from backend.ai.analyst import AlertNotFoundError, explain_alert
from backend.ai.chat import answer_security_question
from backend.ai.investigation import (
    IncidentNotFoundError,
    get_ai_status_overview,
    get_incident_detail,
    investigate_incident,
    list_incidents,
)
from backend.ai.provider import AIProviderError
from backend.ai.schemas import (
    AIStatusResponse,
    AlertExplanationResponse,
    ChatRequest,
    ChatResponse,
    IncidentDetailResponse,
    IncidentListResponse,
)
from backend.hybrid import (
    ANOMALY_ALERT_TYPE,
    check_pre_inference_policy,
    evaluate_hybrid,
)
from backend.schemas import (
    ApprovalDetailResponse,
    ApprovalListResponse,
    ApprovalOrigin,
    ApprovalReviewRequest,
    ApprovalStatus,
    AuthSessionResponse,
    BlockRequest,
    BootstrapAdminRequest,
    BootstrapStatusResponse,
    CreateApprovalRequest,
    CreateUserRequest,
    FirewallDryRunTestRequest,
    FirewallDryRunTestResponse,
    FirewallHealthResponse,
    FirewallIPStatusResponse,
    FirewallOverviewResponse,
    FirewallRollbackRequest,
    FirewallSyncResponse,
    HealthResponse,
    HybridStatusResponse,
    LoginRequest,
    LogoutResponse,
    MarkAllReadResponse,
    NotificationItem,
    NotificationListResponse,
    PredictRequest,
    PredictResponse,
    StatsResponse,
    TrafficControlsResponse,
    TrafficPolicyRequest,
    UnreadCountResponse,
    UpdateUserRequest,
    UserListResponse,
    UserPublic,
    validate_ip_string,
)
from ml.autoencoder import (
    DEFAULT_AE_META_PATH,
    DEFAULT_AE_MODEL_PATH,
    DEFAULT_AE_PREPROCESSOR_PATH,
    load_autoencoder_bundle,
    score_autoencoder,
)
from ml.schema import FEATURES

DEFAULT_MODEL_PATH = "ml/artifacts/model.joblib"


def get_model_path() -> Path:
    """Return the configured Random Forest artifact path."""
    return Path(os.getenv("MODEL_PATH", DEFAULT_MODEL_PATH))


def get_ae_paths() -> tuple[Path, Path, Path, float | None]:
    """Return configured Autoencoder artifact paths and optional threshold override."""
    model_path = Path(os.getenv("AE_MODEL_PATH", str(DEFAULT_AE_MODEL_PATH)))
    preproc_path = Path(
        os.getenv("AE_PREPROCESSOR_PATH", str(DEFAULT_AE_PREPROCESSOR_PATH))
    )
    meta_path = Path(os.getenv("AE_META_PATH", str(DEFAULT_AE_META_PATH)))
    raw_thresh = os.getenv("AE_THRESHOLD")
    threshold_override = float(raw_thresh) if raw_thresh else None
    return model_path, preproc_path, meta_path, threshold_override


def get_block_minutes() -> int:
    """Return default automatic block duration in minutes."""
    return int(os.getenv("BLOCK_MINUTES", "15"))


def get_ml_approval_expiry_minutes() -> int | None:
    """Return optional expiry deadline (minutes) for ML-proposed PENDING approvals."""
    raw = os.getenv("ML_APPROVAL_EXPIRES_MINUTES", "").strip()
    if not raw:
        return None
    try:
        parsed = int(raw)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def _validate_path_ip(ip: str) -> str:
    """Validate path IP parameter and raise HTTP 422 on malformed values."""
    try:
        return validate_ip_string(ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite tables, controlled firewall adapter, and ML artifacts once at startup."""
    app.state.firewall_adapter = firewall.set_firewall_adapter(
        firewall.create_firewall_adapter()
    )
    db.init_db()
    model_path = get_model_path()
    app.state.model = joblib.load(model_path) if model_path.exists() else None

    ae_model_path, ae_preproc_path, ae_meta_path, ae_thresh = get_ae_paths()
    try:
        app.state.ae_bundle = load_autoencoder_bundle(
            model_path=ae_model_path,
            preprocessor_path=ae_preproc_path,
            meta_path=ae_meta_path,
            threshold_override=ae_thresh,
        )
    except Exception:
        app.state.ae_bundle = None
    yield


def _get_request_firewall_adapter() -> firewall.FirewallAdapter:
    """Return active app.state firewall adapter without ever enabling live OS commands."""
    adapter = getattr(app.state, "firewall_adapter", None)
    if adapter is not None:
        return adapter
    return firewall.get_firewall_adapter()


def _protected_ips_for_request(request: Request | None) -> set[str]:
    """Collect current request management IP so operators cannot lock out their session."""
    if request is None:
        return set()
    client_ip = auth.extract_client_ip(request)
    return {client_ip} if client_ip else set()


app = FastAPI(title="ThreatLens API", version="1.2.0", lifespan=lifespan)


def _sanitize_validation_errors(errors: Sequence[Any]) -> list[dict[str, Any]]:
    """Return error type, loc, and msg without echoing submitted input values."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        if not isinstance(err, dict):
            continue
        sanitized.append(
            {
                "type": str(err.get("type", "validation_error")),
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": str(err.get("msg", "Invalid input.")),
            }
        )
    return sanitized


@app.exception_handler(RequestValidationError)
async def handle_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return RFC-compliant JSON 422 responses without exposing submitted inputs."""
    return JSONResponse(
        status_code=422,
        content={"detail": _sanitize_validation_errors(exc.errors())},
    )


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return service status and whether the primary Random Forest model is loaded."""
    return HealthResponse(status="ok", model_loaded=app.state.model is not None)


@app.get("/auth/bootstrap-status", response_model=BootstrapStatusResponse)
def auth_bootstrap_status() -> BootstrapStatusResponse:
    """Return whether initial administrator creation is still required."""
    return BootstrapStatusResponse(
        bootstrap_required=(db.count_users() == 0),
        api_bootstrap_enabled=(auth.get_bootstrap_token() is not None),
    )


@app.post("/auth/bootstrap", response_model=AuthSessionResponse, status_code=201)
def auth_bootstrap(
    payload: BootstrapAdminRequest,
    request: Request,
    response: Response,
) -> AuthSessionResponse:
    """Create the initial ADMIN account using a configured bootstrap token when no users exist."""
    configured_token = auth.get_bootstrap_token()
    if configured_token is None:
        raise HTTPException(
            status_code=403,
            detail="API bootstrap is disabled. Run `python -m backend.bootstrap_admin` locally to initialize the first ADMIN.",
        )
    if not hmac.compare_digest(payload.bootstrap_token, configured_token):
        raise HTTPException(status_code=403, detail="Invalid bootstrap token.")

    try:
        username = auth.normalize_username(payload.username)
        password = auth.validate_password_policy(payload.password, username=username)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    pw_hash = auth.hash_password(password)
    try:
        user = db.bootstrap_first_admin(username=username, password_hash=pw_hash)
    except db.BootstrapNotAllowedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    raw_token, token_hash, csrf_token = auth.generate_session_credentials()
    ttl_minutes = auth.get_session_ttl_minutes()
    session_info = db.create_session(
        user_id=user["id"],
        token_hash=token_hash,
        csrf_token=csrf_token,
        ttl_minutes=ttl_minutes,
        ip_address=auth.extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    auth.set_auth_cookies(
        response,
        request,
        raw_token=raw_token,
        csrf_token=csrf_token,
        max_age_seconds=ttl_minutes * 60,
    )
    return AuthSessionResponse(
        user=UserPublic(**user),
        csrf_token=csrf_token,
        expires_at=str(session_info["expires_at"]),
    )


@app.post("/auth/login", response_model=AuthSessionResponse)
def auth_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
) -> AuthSessionResponse:
    """Authenticate an active user with Argon2id verification, rate limiting, and HttpOnly cookies."""
    cleaned_username = payload.username.strip().lower()
    client_ip = auth.extract_client_ip(request)
    max_attempts, window_seconds = auth.get_login_rate_limit()

    limited, retry_after = db.is_login_rate_limited(
        username=cleaned_username,
        ip_address=client_ip,
        max_attempts=max_attempts,
        window_seconds=window_seconds,
    )
    if limited:
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user_row = db.get_user_for_login(cleaned_username) if cleaned_username else None
    valid = False
    needs_rehash = False
    if user_row is not None:
        valid, needs_rehash = auth.verify_password(
            str(user_row["password_hash"]),
            payload.password,
        )

    if user_row is None or not bool(user_row["is_active"]) or not valid:
        db.record_login_attempt(
            username=cleaned_username,
            ip_address=client_ip,
            success=False,
            retain_seconds=max(window_seconds, 3600),
        )
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    if needs_rehash:
        db.update_user_password_hash(
            int(user_row["id"]),
            auth.hash_password(payload.password),
        )

    db.record_login_attempt(
        username=cleaned_username,
        ip_address=client_ip,
        success=True,
        retain_seconds=max(window_seconds, 3600),
    )

    raw_token, token_hash, csrf_token = auth.generate_session_credentials()
    ttl_minutes = auth.get_session_ttl_minutes()
    session_info = db.create_session(
        user_id=int(user_row["id"]),
        token_hash=token_hash,
        csrf_token=csrf_token,
        ttl_minutes=ttl_minutes,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    sanitized_user = db.get_user_by_id(int(user_row["id"]))
    assert sanitized_user is not None

    auth.set_auth_cookies(
        response,
        request,
        raw_token=raw_token,
        csrf_token=csrf_token,
        max_age_seconds=ttl_minutes * 60,
    )
    return AuthSessionResponse(
        user=UserPublic(**sanitized_user),
        csrf_token=csrf_token,
        expires_at=str(session_info["expires_at"]),
    )


@app.post("/auth/logout", response_model=LogoutResponse)
def auth_logout(request: Request, response: Response) -> LogoutResponse:
    """Revoke the current server-side session (with CSRF protection if active) and clear cookies."""
    raw_token = (request.cookies.get(auth.SESSION_COOKIE_NAME) or "").strip()
    if raw_token:
        session_row = db.get_valid_session_by_token_hash(
            auth.hash_session_token(raw_token)
        )
        if session_row is not None:
            auth.verify_csrf_for_session(request, str(session_row["csrf_token"]))
            db.revoke_session_by_id(int(session_row["session_id"]))
    auth.clear_auth_cookies(response, request)
    return LogoutResponse(status="logged_out")


@app.get("/auth/me", response_model=AuthSessionResponse)
def auth_me(
    current_user: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> AuthSessionResponse:
    """Return the authenticated user profile and CSRF token for the active server session."""
    user = db.get_user_by_id(current_user.user_id)
    if user is None or not user["is_active"]:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")
    return AuthSessionResponse(
        user=UserPublic(**user),
        csrf_token=current_user.csrf_token,
        expires_at=current_user.expires_at,
    )


@app.get("/auth/users", response_model=UserListResponse)
def auth_list_users(
    _: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> UserListResponse:
    """List all operator accounts without exposing password hashes (ADMIN only)."""
    users = db.list_users()
    return UserListResponse(total=len(users), users=[UserPublic(**u) for u in users])


@app.post("/auth/users", response_model=UserPublic, status_code=201)
def auth_create_user(
    payload: CreateUserRequest,
    _: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> UserPublic:
    """Create an ADMIN or ANALYST user account (ADMIN only)."""
    try:
        username = auth.normalize_username(payload.username)
        password = auth.validate_password_policy(payload.password, username=username)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    pw_hash = auth.hash_password(password)
    try:
        user = db.create_user(username=username, password_hash=pw_hash, role=payload.role)
    except db.UserAlreadyExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except db.UserValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return UserPublic(**user)


@app.patch("/auth/users/{user_id}", response_model=UserPublic)
def auth_update_user(
    user_id: int,
    payload: UpdateUserRequest,
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> UserPublic:
    """Update role, active flag, or password for a user while protecting admin continuity (ADMIN only)."""
    if user_id <= 0:
        raise HTTPException(status_code=422, detail="user_id must be a positive integer.")

    existing = db.get_user_by_id(user_id)
    if existing is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} was not found.")

    next_hash: str | None = None
    if payload.password is not None:
        try:
            validated_pw = auth.validate_password_policy(
                payload.password,
                username=str(existing["username"]),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        next_hash = auth.hash_password(validated_pw)

    try:
        updated = db.update_user(
            user_id,
            role=payload.role,
            is_active=payload.is_active,
            password_hash=next_hash,
            acting_user_id=current_admin.user_id,
        )
    except db.UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except db.UserValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return UserPublic(**updated)


@app.get("/hybrid-status", response_model=HybridStatusResponse)
def hybrid_status(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> HybridStatusResponse:
    """Return hybrid Random Forest + Autoencoder readiness and anomaly counts."""
    ae_bundle = getattr(app.state, "ae_bundle", None)
    counts = db.get_hybrid_stats()
    return HybridStatusResponse(
        rf_model_loaded=getattr(app.state, "model", None) is not None,
        ae_model_loaded=ae_bundle is not None,
        ae_threshold=round(ae_bundle.threshold, 6) if ae_bundle is not None else None,
        ae_threshold_key=ae_bundle.threshold_key if ae_bundle is not None else None,
        **counts,
    )


@app.post("/predict", response_model=PredictResponse)
def predict(
    request: PredictRequest,
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> PredictResponse:
    """Apply centralized Traffic Controls precedence, RF + AE detection, and store."""
    start = time.perf_counter()
    now = db.utc_now()
    ts = db.to_iso(now)
    features_dict = request.features.model_dump()

    # 1. Evaluate centralized policy precedence (1. Manual Block, 2. Allowlist, 3. Auto Block).
    policy_state = db.get_effective_ip_policy_state(request.src_ip, now=now)
    pre_action = check_pre_inference_policy(policy_state)

    if pre_action.should_drop:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        flow_id = db.record_flow(
            ts=ts,
            src_ip=request.src_ip,
            dst_ip=request.dst_ip,
            protocol_type=features_dict["protocol_type"],
            service=features_dict["service"],
            label=None,
            confidence=None,
            action="dropped_blocked_ip",
            latency_ms=latency_ms,
            anomaly_score=None,
            is_anomalous=False,
            detection_status=pre_action.detection_status,
            detection_source=pre_action.detection_source,
            detection_reason=pre_action.detection_reason,
        )
        return PredictResponse(
            flow_id=flow_id,
            timestamp=ts,
            label=None,
            predicted_class=None,
            is_attack=False,
            confidence=None,
            anomaly_score=None,
            is_anomalous=False,
            detection_status=pre_action.detection_status,
            severity=None,
            detection_source=pre_action.detection_source,
            detection_reason=pre_action.detection_reason,
            action="dropped_blocked_ip",
            latency_ms=latency_ms,
        )

    # 2. Ensure the primary Random Forest model loaded at startup is available.
    model = getattr(app.state, "model", None)
    if model is None:
        raise HTTPException(
            status_code=503,
            detail="Model not loaded. Run `python -m ml.train` first.",
        )

    # 3. Run primary Random Forest inference safely.
    row_df = pd.DataFrame([features_dict], columns=FEATURES)
    try:
        probs = model.predict_proba(row_df)[0]
        best_idx = int(np.argmax(probs))
        rf_label = str(model.classes_[best_idx])
        rf_confidence = round(float(probs[best_idx]), 6)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Primary model inference failed: {exc}",
        ) from exc

    # 4. Run secondary Autoencoder anomaly detector independently; fail open to RF-only.
    ae_bundle = getattr(app.state, "ae_bundle", None)
    anomaly_score: float | None = None
    is_anomalous = False
    ae_threshold: float | None = None
    ae_available = ae_bundle is not None
    ae_error: str | None = None

    if ae_bundle is not None:
        ae_threshold = ae_bundle.threshold
        try:
            anomaly_score, is_anomalous = score_autoencoder(ae_bundle, row_df)
        except Exception as exc:
            ae_error = str(exc)
            anomaly_score = None
            is_anomalous = False

    # 5. Evaluate unified hybrid + manual policy decision without altering thresholds.
    decision = evaluate_hybrid(
        rf_label=rf_label,
        rf_confidence=rf_confidence,
        anomaly_score=anomaly_score,
        is_anomalous=is_anomalous,
        ae_threshold=ae_threshold,
        ae_available=ae_available,
        ae_error=ae_error,
        policy_state=policy_state,
    )
    latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

    # 6. Store flow, alert, and auto-block (RF high-confidence attacks unless allowlisted).
    flow_id = db.record_flow(
        ts=ts,
        src_ip=request.src_ip,
        dst_ip=request.dst_ip,
        protocol_type=features_dict["protocol_type"],
        service=features_dict["service"],
        label=decision.predicted_class,
        confidence=decision.confidence,
        action=decision.action,
        latency_ms=latency_ms,
        anomaly_score=decision.anomaly_score,
        is_anomalous=decision.is_anomalous,
        detection_status=decision.detection_status,
        detection_source=decision.detection_source,
        detection_reason=decision.detection_reason,
    )

    alert_id: int | None = None
    if decision.create_alert and decision.severity is not None:
        alert_type = (
            decision.predicted_class if decision.is_attack else ANOMALY_ALERT_TYPE
        )
        alert_id = db.record_alert(
            flow_id=flow_id,
            ts=ts,
            src_ip=request.src_ip,
            attack_type=alert_type,
            confidence=decision.confidence,
            severity=decision.severity,
            anomaly_score=decision.anomaly_score,
            is_anomalous=decision.is_anomalous,
            detection_status=decision.detection_status,
            detection_source=decision.detection_source,
            detection_reason=decision.detection_reason,
        )

    approval_request_id: int | None = None
    approval_status: str | None = None
    if decision.action == "blocked" and alert_id is not None:
        # Phase 2A: Create/reuse PENDING HITL approval (default 15m) without blocking immediately.
        approval_detail, _ = db.create_or_get_ml_block_approval(
            alert_id=alert_id,
            flow_id=flow_id,
            source_ip=request.src_ip,
            attack_classification=decision.predicted_class,
            confidence=decision.confidence,
            anomaly_score=decision.anomaly_score,
            detection_source=decision.detection_source,
            severity=decision.severity or "high",
            reason=decision.detection_reason,
            block_duration_minutes=15,
            expires_in_minutes=get_ml_approval_expiry_minutes(),
            now=now,
        )
        approval_request_id = int(approval_detail["id"])
        approval_status = str(approval_detail["status"])

    return PredictResponse(
        flow_id=flow_id,
        timestamp=ts,
        label=decision.predicted_class,
        predicted_class=decision.predicted_class,
        is_attack=decision.is_attack,
        confidence=decision.confidence,
        anomaly_score=decision.anomaly_score,
        is_anomalous=decision.is_anomalous,
        detection_status=decision.detection_status,
        severity=decision.severity,
        detection_source=decision.detection_source,
        detection_reason=decision.detection_reason,
        action=decision.action,
        latency_ms=latency_ms,
        approval_request_id=approval_request_id,
        approval_status=approval_status,
    )


@app.get("/alerts")
def alerts(
    limit: int = Query(default=50, ge=1, le=500),
    attack_type: str | None = Query(default=None),
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> list[dict[str, Any]]:
    """Return newest alerts first, optionally filtered by attack_type."""
    return db.get_alerts(limit=limit, attack_type=attack_type or None)


@app.get("/stats", response_model=StatsResponse)
def stats(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> StatsResponse:
    """Return dashboard statistics from SQLite."""
    return StatsResponse(**db.get_stats())


@app.get("/blocklist")
def get_blocklist(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> list[dict[str, Any]]:
    """Return active, non-expired blocks."""
    return db.get_active_blocks()


@app.post("/blocklist")
def create_block(
    request: BlockRequest,
    http_request: Request,
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> dict[str, Any]:
    """Manually apply an emergency direct block + linked ADMIN override audit (ADMIN only)."""
    try:
        block, created = db.add_block(
            ip=request.ip,
            reason=request.reason,
            minutes=request.minutes,
            blocked_by="admin",
            actor_source=current_admin.username,
            actor_user_id=current_admin.user_id,
            firewall_adapter=_get_request_firewall_adapter(),
            protected_ips=_protected_ips_for_request(http_request),
        )
    except firewall.ProtectedIPError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except firewall.FirewallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {
        "status": "blocked" if created else "already_blocked",
        "block": block,
    }


@app.delete("/blocklist/{ip}")
def delete_block(
    ip: str,
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> dict[str, Any]:
    """Unblock an IP by marking active entries inactive and clearing adapter rule (ADMIN only)."""
    valid_ip = _validate_path_ip(ip)
    try:
        updated = db.unblock_ip(
            valid_ip,
            source=current_admin.username,
            firewall_adapter=_get_request_firewall_adapter(),
        )
    except firewall.FirewallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"status": "unblocked", "ip": valid_ip, "updated": updated}


@app.get("/traffic-controls", response_model=TrafficControlsResponse)
def get_traffic_controls(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> TrafficControlsResponse:
    """Return active block/allowlist/monitor policies, monitored stats, observed IPs, and audit."""
    return TrafficControlsResponse(**db.get_traffic_controls_state())


@app.post("/traffic-controls")
def create_or_update_traffic_policy(
    request: TrafficPolicyRequest,
    http_request: Request,
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> dict[str, Any]:
    """Create or update a manual Block, Allowlist, or Monitor-only policy for an IP (ADMIN only)."""
    try:
        policy, updated, conflict_warning = db.upsert_traffic_policy(
            ip=request.ip,
            policy_type=request.policy_type,
            reason=request.reason,
            minutes=request.minutes,
            force=request.force,
            actor_source=current_admin.username,
            actor_user_id=current_admin.user_id,
            firewall_adapter=_get_request_firewall_adapter(),
            protected_ips=_protected_ips_for_request(http_request),
        )
    except db.PolicyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except firewall.ProtectedIPError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except firewall.FirewallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return {
        "status": "saved" if updated else "unchanged",
        "policy": policy,
        "conflict_warning": conflict_warning,
    }


@app.delete("/traffic-controls/{policy_type}/{ip}")
def delete_traffic_policy(
    policy_type: Literal["block", "allowlist", "monitor"],
    ip: str,
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> dict[str, Any]:
    """Deactivate an active manual or automatic policy for an IP (ADMIN only)."""
    valid_ip = _validate_path_ip(ip)
    try:
        updated = db.remove_traffic_policy(
            ip=valid_ip,
            policy_type=policy_type,
            actor_source=current_admin.username,
            firewall_adapter=_get_request_firewall_adapter(),
        )
    except firewall.FirewallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {
        "status": "removed",
        "policy_type": policy_type,
        "ip": valid_ip,
        "updated": updated,
    }


@app.post("/reset")
def reset(
    _: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> dict[str, str]:
    """Clear all flows, alerts, blocklist, policies, audit entries, and AI cache (ADMIN only)."""
    db.reset_all()
    return {"status": "reset"}


@app.get("/ai/status", response_model=AIStatusResponse)
def ai_status(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> AIStatusResponse:
    """Return non-secret AI configuration readiness and stored investigation overview."""
    return get_ai_status_overview()


@app.post("/ai/explain-alert/{alert_id}", response_model=AlertExplanationResponse)
def ai_explain_alert(
    alert_id: int,
    refresh: bool = Query(default=False),
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> AlertExplanationResponse:
    """Generate or retrieve a cached AI explanation for an alert without altering policies."""
    try:
        return explain_alert(alert_id, refresh=refresh)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.get("/ai/incidents", response_model=IncidentListResponse)
def ai_incidents(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> IncidentListResponse:
    """Correlate alerts deterministically and return incident summaries."""
    return list_incidents()


@app.get("/ai/incidents/{incident_id}", response_model=IncidentDetailResponse)
def ai_incident_detail(
    incident_id: str,
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> IncidentDetailResponse:
    """Return correlated incident evidence and any cached AI investigation report."""
    try:
        return get_incident_detail(incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/ai/investigate/{incident_id}", response_model=IncidentDetailResponse)
def ai_investigate_incident(
    incident_id: str,
    refresh: bool = Query(default=False),
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> IncidentDetailResponse:
    """Generate or retrieve a cached AI investigation report for a correlated incident."""
    try:
        return investigate_incident(incident_id, refresh=refresh)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/ai/chat", response_model=ChatResponse)
def ai_chat(
    request: ChatRequest,
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> ChatResponse:
    """Answer analyst questions using bounded read-only SQLite evidence."""
    try:
        return answer_security_question(request)
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


def _handle_approval_review(
    approval_id: int,
    *,
    decision: Literal["APPROVED", "REJECTED"],
    payload: ApprovalReviewRequest | None,
    current_user: auth.AuthenticatedSession,
    http_request: Request | None = None,
) -> ApprovalDetailResponse:
    """Shared atomic handler deriving reviewer identity and enforcing duration RBAC."""
    if approval_id <= 0:
        raise HTTPException(status_code=422, detail="approval_id must be a positive integer.")
    note = payload.reviewer_note if payload is not None else None
    selected_minutes = payload.block_duration_minutes if payload is not None else None
    permanent = bool(payload.permanent) if payload is not None else False

    if decision == "APPROVED" and permanent and current_user.role != "ADMIN":
        raise HTTPException(
            status_code=403,
            detail="Administrator (ADMIN) privileges are required for permanent blocks.",
        )

    try:
        detail = db.review_approval_request(
            approval_id,
            decision=decision,
            reviewer_note=note,
            block_duration_minutes=selected_minutes,
            permanent=permanent,
            reviewed_by=current_user.username,
            reviewed_by_user_id=current_user.user_id,
            reviewer_role=current_user.role,
            firewall_adapter=_get_request_firewall_adapter(),
            protected_ips=_protected_ips_for_request(http_request),
        )
    except db.ApprovalPermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except db.ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except db.ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except db.ApprovalValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return ApprovalDetailResponse(**detail)


@app.get("/approvals", response_model=ApprovalListResponse)
def get_approvals(
    status: ApprovalStatus | None = Query(default=None),
    origin: ApprovalOrigin | None = Query(default=None),
    alert_id: int | None = Query(default=None, gt=0),
    limit: int = Query(default=100, ge=1, le=500),
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> ApprovalListResponse:
    """List pending and historical human-in-the-loop approval & override records."""
    return ApprovalListResponse(
        **db.list_approval_requests(
            status=status,
            origin=origin,
            alert_id=alert_id,
            limit=limit,
        )
    )


@app.get("/approvals/{approval_id}", response_model=ApprovalDetailResponse)
def get_approval_detail(
    approval_id: int,
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> ApprovalDetailResponse:
    """Retrieve one approval request and its immutable audit history."""
    if approval_id <= 0:
        raise HTTPException(status_code=422, detail="approval_id must be a positive integer.")
    try:
        detail = db.get_approval_request_detail(approval_id)
    except db.ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return ApprovalDetailResponse(**detail)


@app.post("/approvals", response_model=ApprovalDetailResponse, status_code=201)
def create_approval(
    request: CreateApprovalRequest,
    response: Response,
    current_user: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> ApprovalDetailResponse:
    """Idempotently create or return an existing PENDING approval request for the same IP & action."""
    try:
        detail = db.create_approval_request(
            alert_id=request.alert_id,
            proposed_action=request.proposed_action,
            source_ip=request.source_ip,
            expires_in_minutes=request.expires_in_minutes,
            block_duration_minutes=request.block_duration_minutes,
            note=request.note,
            requested_by=current_user.username,
            requested_by_user_id=current_user.user_id,
            origin="ADMIN",
        )
    except db.ApprovalAlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except db.ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except db.ApprovalValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    response.status_code = 200 if detail.get("already_exists") else 201
    return ApprovalDetailResponse(**detail)


@app.post("/approvals/{approval_id}/approve", response_model=ApprovalDetailResponse)
def approve_request(
    approval_id: int,
    http_request: Request,
    payload: ApprovalReviewRequest | None = Body(default=None),
    current_user: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> ApprovalDetailResponse:
    """Atomically approve a PENDING request and apply controlled firewall enforcement if BLOCK."""
    return _handle_approval_review(
        approval_id,
        decision="APPROVED",
        payload=payload,
        current_user=current_user,
        http_request=http_request,
    )


@app.post("/approvals/{approval_id}/reject", response_model=ApprovalDetailResponse)
def reject_request(
    approval_id: int,
    payload: ApprovalReviewRequest | None = Body(default=None),
    current_user: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> ApprovalDetailResponse:
    """Atomically reject a PENDING request without touching the firewall adapter."""
    return _handle_approval_review(
        approval_id,
        decision="REJECTED",
        payload=payload,
        current_user=current_user,
    )


@app.post("/approvals/{approval_id}/execute", response_model=ApprovalDetailResponse)
def execute_approval_endpoint(
    approval_id: int,
    http_request: Request,
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> ApprovalDetailResponse:
    """Idempotently execute or retry an APPROVED BLOCK approval against the firewall adapter (ADMIN)."""
    if approval_id <= 0:
        raise HTTPException(status_code=422, detail="approval_id must be a positive integer.")
    try:
        detail = db.execute_approved_block(
            approval_id,
            executed_by=current_admin.username,
            executed_by_user_id=current_admin.user_id,
            firewall_adapter=_get_request_firewall_adapter(),
            protected_ips=_protected_ips_for_request(http_request),
        )
    except db.ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except db.ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except db.ApprovalValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return ApprovalDetailResponse(**detail)


@app.post("/approvals/{approval_id}/rollback", response_model=ApprovalDetailResponse)
def rollback_approval_endpoint(
    approval_id: int,
    payload: FirewallRollbackRequest | None = Body(default=None),
    current_admin: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> ApprovalDetailResponse:
    """Roll back an executed APPROVED BLOCK enforcement via the firewall adapter & SQLite (ADMIN)."""
    if approval_id <= 0:
        raise HTTPException(status_code=422, detail="approval_id must be a positive integer.")
    reason = payload.reason if payload is not None else None
    try:
        detail = db.rollback_approved_block(
            approval_id,
            rolled_back_by=current_admin.username,
            rolled_back_by_user_id=current_admin.user_id,
            reason=reason,
            firewall_adapter=_get_request_firewall_adapter(),
        )
    except db.ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except db.ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except db.ApprovalValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return ApprovalDetailResponse(**detail)


@app.get("/firewall/status", response_model=FirewallHealthResponse)
def get_firewall_health(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> FirewallHealthResponse:
    """Return firewall adapter health separately from SQLite application policy blocks."""
    adapter = _get_request_firewall_adapter()
    health_res = adapter.health_check()
    sqlite_blocks = len(db.get_active_blocks())
    mode_label = (
        "DRY RUN"
        if adapter.is_dry_run
        else "MOCK"
        if adapter.adapter_name == "mock"
        else health_res.mode.upper()
    )
    return FirewallHealthResponse(
        healthy=health_res.healthy,
        adapter_name=health_res.adapter_name,
        mode=mode_label,
        real_enforcement_enabled=health_res.real_enforcement_enabled,
        os_enforcement_status="DISABLED",
        active_enforced_count=health_res.active_enforced_count,
        sqlite_active_policy_blocks=sqlite_blocks,
        message=health_res.message,
        checked_at=health_res.checked_at,
    )


@app.get("/firewall/overview", response_model=FirewallOverviewResponse)
def get_firewall_overview(
    history_limit: int = Query(default=100, ge=1, le=500),
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> FirewallOverviewResponse:
    """Return adapter health, aggregate execution metrics, active simulated rules, and history."""
    adapter = _get_request_firewall_adapter()
    state = db.get_firewall_monitoring_state(
        firewall_adapter=adapter,
        history_limit=history_limit,
    )
    return FirewallOverviewResponse(**state)


@app.get("/firewall/status/{ip}", response_model=FirewallIPStatusResponse)
def get_firewall_ip_status(
    ip: str,
    http_request: Request,
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> FirewallIPStatusResponse:
    """Compare SQLite policy state, protected-IP status, and firewall adapter state for one IP."""
    valid_ip = _validate_path_ip(ip)
    adapter = _get_request_firewall_adapter()
    st = adapter.get_status(valid_ip)
    is_prot, prot_reason = firewall.is_protected_ip(
        valid_ip, protected_ips=_protected_ips_for_request(http_request)
    )
    return FirewallIPStatusResponse(
        ip=st.ip,
        policy_blocked=db.is_ip_blocked(valid_ip),
        is_protected=is_prot,
        protected_reason=prot_reason,
        adapter_name=st.adapter_name,
        enforced=st.enforced,
        blocked_at=st.blocked_at,
        expires_at=st.expires_at,
        reason=st.reason,
        reference_id=st.reference_id,
        dry_run=st.dry_run,
        real_enforcement=st.real_enforcement,
    )


@app.post("/firewall/dry-run-test", response_model=FirewallDryRunTestResponse)
def run_firewall_dry_run_test(
    payload: FirewallDryRunTestRequest,
    http_request: Request,
    _: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> FirewallDryRunTestResponse:
    """Admin-only non-destructive dry-run test; validates protected IPs without touching SQLite or OS firewall."""
    active_adapter = _get_request_firewall_adapter()
    protected = _protected_ips_for_request(http_request)
    is_prot, prot_reason = firewall.is_protected_ip(payload.ip, protected_ips=protected)
    now = db.utc_now()
    now_iso = db.to_iso(now)
    mode_label = (
        "DRY RUN"
        if active_adapter.is_dry_run
        else "MOCK"
        if active_adapter.adapter_name == "mock"
        else active_adapter.adapter_name.upper()
    )

    if is_prot:
        return FirewallDryRunTestResponse(
            ip=payload.ip,
            allowed=False,
            is_protected=True,
            protected_reason=prot_reason,
            adapter_name="dry_run",
            active_configured_adapter=active_adapter.adapter_name,
            mode=mode_label,
            dry_run=True,
            real_enforcement=False,
            duration_minutes=payload.duration_minutes,
            expires_at=None,
            status="PROTECTED_REFUSED",
            message=prot_reason or f"IP {payload.ip} is protected from firewall blocking.",
            checked_at=now_iso,
        )

    sandbox_adapter = firewall.DryRunFirewallAdapter(protected_ips=protected)
    try:
        op = sandbox_adapter.add_block(
            payload.ip,
            payload.duration_minutes,
            payload.reason,
            reference_id="admin_dry_run_test",
            protected_ips=protected,
            now=now,
        )
    except firewall.ProtectedIPError as exc:
        return FirewallDryRunTestResponse(
            ip=payload.ip,
            allowed=False,
            is_protected=True,
            protected_reason=str(exc),
            adapter_name="dry_run",
            active_configured_adapter=active_adapter.adapter_name,
            mode=mode_label,
            dry_run=True,
            real_enforcement=False,
            duration_minutes=payload.duration_minutes,
            expires_at=None,
            status="PROTECTED_REFUSED",
            message=str(exc),
            checked_at=now_iso,
        )
    except firewall.FirewallError as exc:
        return FirewallDryRunTestResponse(
            ip=payload.ip,
            allowed=False,
            is_protected=False,
            protected_reason=None,
            adapter_name="dry_run",
            active_configured_adapter=active_adapter.adapter_name,
            mode=mode_label,
            dry_run=True,
            real_enforcement=False,
            duration_minutes=payload.duration_minutes,
            expires_at=None,
            status="FAILED",
            message=str(exc),
            checked_at=now_iso,
        )

    duration_text = (
        f"{payload.duration_minutes} minutes"
        if payload.duration_minutes is not None
        else "Permanent"
    )
    return FirewallDryRunTestResponse(
        ip=op.ip,
        allowed=op.success,
        is_protected=False,
        protected_reason=None,
        adapter_name=op.adapter_name,
        active_configured_adapter=active_adapter.adapter_name,
        mode=mode_label,
        dry_run=True,
        real_enforcement=False,
        duration_minutes=op.duration_minutes,
        expires_at=op.expires_at,
        status="DRY_RUN_OK" if op.success else "FAILED",
        message=(
            f"Dry-run test succeeded for {op.ip} ({duration_text}). "
            f"OS firewall enforcement remains DISABLED; no SQLite blocklist or pf rule was created."
        ),
        checked_at=op.timestamp,
    )


@app.post("/firewall/sync-expired", response_model=FirewallSyncResponse)
def sync_expired_firewall_rules(
    _: auth.AuthenticatedSession = Depends(auth.require_admin_user),
) -> FirewallSyncResponse:
    """Expire stale SQLite blocklist policies and clear matching adapter rules (ADMIN)."""
    adapter = _get_request_firewall_adapter()
    cleaned = db.sync_expired_blocks(firewall_adapter=adapter)
    return FirewallSyncResponse(
        adapter_name=adapter.adapter_name,
        cleaned_ips=cleaned,
        cleaned_count=len(cleaned),
    )


@app.get("/notifications", response_model=NotificationListResponse)
def get_notifications(
    unread_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> NotificationListResponse:
    """Return persistent in-app notifications newest first with unread count."""
    return NotificationListResponse(
        **db.list_notifications(unread_only=unread_only, limit=limit)
    )


@app.get("/notifications/unread-count", response_model=UnreadCountResponse)
def get_notifications_unread_count(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> UnreadCountResponse:
    """Return current unread in-app notification count."""
    return UnreadCountResponse(unread_count=db.get_unread_notification_count())


@app.post("/notifications/read-all", response_model=MarkAllReadResponse)
def read_all_notifications(
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> MarkAllReadResponse:
    """Mark all unread in-app notifications as read."""
    return MarkAllReadResponse(**db.mark_all_notifications_read())


@app.post("/notifications/{notification_id}/read", response_model=NotificationItem)
def read_one_notification(
    notification_id: int,
    _: auth.AuthenticatedSession = Depends(auth.require_authenticated_user),
) -> NotificationItem:
    """Mark a single in-app notification as read."""
    if notification_id <= 0:
        raise HTTPException(
            status_code=422, detail="notification_id must be a positive integer."
        )
    try:
        item = db.mark_notification_read(notification_id)
    except db.NotificationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return NotificationItem(**item)
