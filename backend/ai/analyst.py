"""AI Alert Explanation workflow with SQLite caching and strict Pydantic validation."""

from __future__ import annotations

import json
import httpx

from backend import db
from backend.ai.config import AIConfig, get_ai_config
from backend.ai.context_builder import build_alert_context
from backend.ai.prompts import (
    ALERT_EXPLANATION_SYSTEM_PROMPT,
    serialize_evidence_envelope,
)
from backend.ai.provider import generate_structured
from backend.ai.schemas import AlertExplanationReport, AlertExplanationResponse


class AlertNotFoundError(LookupError):
    """Raised when the requested alert ID does not exist in SQLite."""


def explain_alert(
    alert_id: int,
    *,
    refresh: bool = False,
    config: AIConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> AlertExplanationResponse:
    """Generate or return a cached Pydantic-validated AI explanation for an alert."""
    context = build_alert_context(alert_id)
    if context is None:
        raise AlertNotFoundError(f"Alert {alert_id} was not found.")

    target_id = str(alert_id)
    if not refresh:
        cached_row = db.get_ai_investigation("alert", target_id)
        if cached_row is not None:
            try:
                cached_report = AlertExplanationReport.model_validate_json(
                    cached_row["report_json"]
                )
                return AlertExplanationResponse(
                    investigation_id=cached_row["id"],
                    alert_id=alert_id,
                    provider=cached_row["provider"],
                    model=cached_row["model"],
                    cached=True,
                    created_at=cached_row["updated_at"],
                    alert_snapshot=context["alert"],
                    policy_context=context["policy_context"],
                    explanation=cached_report,
                )
            except Exception:
                pass

    cfg = config or get_ai_config()
    report = generate_structured(
        system_prompt=ALERT_EXPLANATION_SYSTEM_PROMPT,
        user_content=serialize_evidence_envelope(context),
        response_model=AlertExplanationReport,
        config=cfg,
        max_tokens=2048,
        transport=transport,
    )

    now_iso = db.to_iso(db.utc_now())
    investigation_id = f"inv-alert-{alert_id}"
    saved = db.save_ai_investigation(
        investigation_id=investigation_id,
        target_type="alert",
        target_id=target_id,
        report_json=json.dumps(report.model_dump(), ensure_ascii=True),
        provider=cfg.provider,
        model=cfg.model,
        status="completed",
        ts=now_iso,
    )

    return AlertExplanationResponse(
        investigation_id=saved["id"],
        alert_id=alert_id,
        provider=saved["provider"],
        model=saved["model"],
        cached=False,
        created_at=saved["updated_at"],
        alert_snapshot=context["alert"],
        policy_context=context["policy_context"],
        explanation=report,
    )
