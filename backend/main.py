"""FastAPI backend serving hybrid Random Forest + Autoencoder NSL-KDD detection."""

from contextlib import asynccontextmanager
import os
from pathlib import Path
import time
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
import joblib
import numpy as np
import pandas as pd

from backend import db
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
    BlockRequest,
    HealthResponse,
    HybridStatusResponse,
    PredictRequest,
    PredictResponse,
    StatsResponse,
    TrafficControlsResponse,
    TrafficPolicyRequest,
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


def _validate_path_ip(ip: str) -> str:
    """Validate path IP parameter and raise HTTP 422 on malformed values."""
    try:
        return validate_ip_string(ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite tables and load Random Forest and Autoencoder once at startup."""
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


app = FastAPI(title="ThreatLens API", version="1.2.0", lifespan=lifespan)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return service status and whether the primary Random Forest model is loaded."""
    return HealthResponse(status="ok", model_loaded=app.state.model is not None)


@app.get("/hybrid-status", response_model=HybridStatusResponse)
def hybrid_status() -> HybridStatusResponse:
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
def predict(request: PredictRequest) -> PredictResponse:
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

    if decision.create_alert and decision.severity is not None:
        alert_type = (
            decision.predicted_class if decision.is_attack else ANOMALY_ALERT_TYPE
        )
        db.record_alert(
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

    if decision.action == "blocked":
        db.add_block(
            ip=request.src_ip,
            reason=f"Auto-blocked {decision.predicted_class} ({decision.confidence:.2%})",
            minutes=get_block_minutes(),
            blocked_by="auto",
            now=now,
        )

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
    )


@app.get("/alerts")
def alerts(
    limit: int = Query(default=50, ge=1, le=500),
    attack_type: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    """Return newest alerts first, optionally filtered by attack_type."""
    return db.get_alerts(limit=limit, attack_type=attack_type or None)


@app.get("/stats", response_model=StatsResponse)
def stats() -> StatsResponse:
    """Return dashboard statistics from SQLite."""
    return StatsResponse(**db.get_stats())


@app.get("/blocklist")
def get_blocklist() -> list[dict[str, Any]]:
    """Return active, non-expired blocks."""
    return db.get_active_blocks()


@app.post("/blocklist")
def create_block(request: BlockRequest) -> dict[str, Any]:
    """Manually block an IP without creating duplicate active blocks."""
    block, created = db.add_block(
        ip=request.ip,
        reason=request.reason,
        minutes=request.minutes,
        blocked_by="admin",
    )
    return {
        "status": "blocked" if created else "already_blocked",
        "block": block,
    }


@app.delete("/blocklist/{ip}")
def delete_block(ip: str) -> dict[str, Any]:
    """Unblock an IP by marking active entries inactive (active=0)."""
    valid_ip = _validate_path_ip(ip)
    updated = db.unblock_ip(valid_ip)
    return {"status": "unblocked", "ip": valid_ip, "updated": updated}


@app.get("/traffic-controls", response_model=TrafficControlsResponse)
def get_traffic_controls() -> TrafficControlsResponse:
    """Return active block/allowlist/monitor policies, monitored stats, observed IPs, and audit."""
    return TrafficControlsResponse(**db.get_traffic_controls_state())


@app.post("/traffic-controls")
def create_or_update_traffic_policy(
    request: TrafficPolicyRequest,
) -> dict[str, Any]:
    """Create or update a manual Block, Allowlist, or Monitor-only policy for an IP."""
    try:
        policy, updated, conflict_warning = db.upsert_traffic_policy(
            ip=request.ip,
            policy_type=request.policy_type,
            reason=request.reason,
            minutes=request.minutes,
            force=request.force,
        )
    except db.PolicyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return {
        "status": "saved" if updated else "unchanged",
        "policy": policy,
        "conflict_warning": conflict_warning,
    }


@app.delete("/traffic-controls/{policy_type}/{ip}")
def delete_traffic_policy(
    policy_type: Literal["block", "allowlist", "monitor"],
    ip: str,
) -> dict[str, Any]:
    """Deactivate an active manual or automatic policy for an IP."""
    valid_ip = _validate_path_ip(ip)
    updated = db.remove_traffic_policy(ip=valid_ip, policy_type=policy_type)
    return {
        "status": "removed",
        "policy_type": policy_type,
        "ip": valid_ip,
        "updated": updated,
    }


@app.post("/reset")
def reset() -> dict[str, str]:
    """Clear all flows, alerts, blocklist, policies, audit entries, and AI cache."""
    db.reset_all()
    return {"status": "reset"}


@app.get("/ai/status", response_model=AIStatusResponse)
def ai_status() -> AIStatusResponse:
    """Return non-secret AI configuration readiness and stored investigation overview."""
    return get_ai_status_overview()


@app.post("/ai/explain-alert/{alert_id}", response_model=AlertExplanationResponse)
def ai_explain_alert(
    alert_id: int,
    refresh: bool = Query(default=False),
) -> AlertExplanationResponse:
    """Generate or retrieve a cached AI explanation for an alert without altering policies."""
    try:
        return explain_alert(alert_id, refresh=refresh)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.get("/ai/incidents", response_model=IncidentListResponse)
def ai_incidents() -> IncidentListResponse:
    """Correlate alerts deterministically and return incident summaries."""
    return list_incidents()


@app.get("/ai/incidents/{incident_id}", response_model=IncidentDetailResponse)
def ai_incident_detail(incident_id: str) -> IncidentDetailResponse:
    """Return correlated incident evidence and any cached AI investigation report."""
    try:
        return get_incident_detail(incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/ai/investigate/{incident_id}", response_model=IncidentDetailResponse)
def ai_investigate_incident(
    incident_id: str,
    refresh: bool = Query(default=False),
) -> IncidentDetailResponse:
    """Generate or retrieve a cached AI investigation report for a correlated incident."""
    try:
        return investigate_incident(incident_id, refresh=refresh)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/ai/chat", response_model=ChatResponse)
def ai_chat(request: ChatRequest) -> ChatResponse:
    """Answer analyst questions using bounded read-only SQLite evidence."""
    try:
        return answer_security_question(request)
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
