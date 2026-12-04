"""FastAPI backend serving real-time NSL-KDD predictions, alerts, and blocklist."""

from contextlib import asynccontextmanager
import os
from pathlib import Path
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Query
import joblib
import numpy as np
import pandas as pd

from backend import db
from backend.policy import decide
from backend.schemas import (
    BlockRequest,
    HealthResponse,
    PredictRequest,
    PredictResponse,
    StatsResponse,
)
from ml.schema import FEATURES

DEFAULT_MODEL_PATH = "ml/artifacts/model.joblib"


def get_model_path() -> Path:
    """Return the configured model artifact path."""
    return Path(os.getenv("MODEL_PATH", DEFAULT_MODEL_PATH))


def get_block_minutes() -> int:
    """Return default automatic block duration in minutes."""
    return int(os.getenv("BLOCK_MINUTES", "15"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite tables and load the ML pipeline once at startup."""
    db.init_db()
    model_path = get_model_path()
    app.state.model = joblib.load(model_path) if model_path.exists() else None
    yield


app = FastAPI(title="ThreatLens API", version="1.0.0", lifespan=lifespan)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return service status and whether the ML model is loaded."""
    return HealthResponse(status="ok", model_loaded=app.state.model is not None)


@app.post("/predict", response_model=PredictResponse)
def predict(request: PredictRequest) -> PredictResponse:
    """Check blocklist, run the loaded ML pipeline if needed, apply policy, and store."""
    start = time.perf_counter()
    now = db.utc_now()
    ts = db.to_iso(now)
    features_dict = request.features.model_dump()

    # 1. Skip model inference when the source IP is already actively blocked.
    if db.is_ip_blocked(request.src_ip, now=now):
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
        )
        return PredictResponse(
            flow_id=flow_id,
            timestamp=ts,
            label=None,
            is_attack=False,
            confidence=None,
            action="dropped_blocked_ip",
            latency_ms=latency_ms,
        )

    # 2. Ensure the model loaded at startup is available.
    model = app.state.model
    if model is None:
        raise HTTPException(
            status_code=503,
            detail="Model not loaded. Run `python -m ml.train` first.",
        )

    # 3. Pass a DataFrame with all 41 raw feature columns in exact order.
    row_df = pd.DataFrame([features_dict], columns=FEATURES)
    probs = model.predict_proba(row_df)[0]
    best_idx = int(np.argmax(probs))
    label = str(model.classes_[best_idx])
    confidence = round(float(probs[best_idx]), 6)

    action, severity = decide(label, confidence)
    is_attack = label != "Normal"
    latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

    # 4. Store flow, and create an alert and/or temporary block if required.
    flow_id = db.record_flow(
        ts=ts,
        src_ip=request.src_ip,
        dst_ip=request.dst_ip,
        protocol_type=features_dict["protocol_type"],
        service=features_dict["service"],
        label=label,
        confidence=confidence,
        action=action,
        latency_ms=latency_ms,
    )

    if action in ("flagged", "blocked") and severity is not None:
        db.record_alert(
            flow_id=flow_id,
            ts=ts,
            src_ip=request.src_ip,
            attack_type=label,
            confidence=confidence,
            severity=severity,
        )

    if action == "blocked":
        db.add_block(
            ip=request.src_ip,
            reason=f"Auto-blocked {label} ({confidence:.2%})",
            minutes=get_block_minutes(),
            blocked_by="auto",
            now=now,
        )

    return PredictResponse(
        flow_id=flow_id,
        timestamp=ts,
        label=label,
        is_attack=is_attack,
        confidence=confidence,
        action=action,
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
    updated = db.unblock_ip(ip)
    return {"status": "unblocked", "ip": ip, "updated": updated}


@app.post("/reset")
def reset() -> dict[str, str]:
    """Clear all flows, alerts, and blocklist entries."""
    db.reset_all()
    return {"status": "reset"}
