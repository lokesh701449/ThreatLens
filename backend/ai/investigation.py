"""AI Incident Investigation workflow and AI readiness overview builders."""

from __future__ import annotations

import json
import httpx

from backend import db
from backend.ai.config import AIConfig, get_ai_config
from backend.ai.incident_correlator import (
    get_incident_with_evidence,
    sync_and_list_incidents,
)
from backend.ai.prompts import (
    INCIDENT_INVESTIGATION_SYSTEM_PROMPT,
    serialize_evidence_envelope,
)
from backend.ai.provider import generate_structured
from backend.ai.schemas import (
    AIStatusResponse,
    AlertExplanationReport,
    IncidentDetailResponse,
    IncidentInvestigationReport,
    IncidentListResponse,
    RecentInvestigationPreview,
)


class IncidentNotFoundError(LookupError):
    """Raised when the requested correlated incident ID does not exist."""


def list_incidents() -> IncidentListResponse:
    """Run deterministic alert correlation and return incident overview metrics."""
    incidents = sync_and_list_incidents(limit=100)
    investigated = sum(1 for item in incidents if item.status == "investigated")
    awaiting = len(incidents) - investigated
    return IncidentListResponse(
        incidents=incidents,
        total_incidents=len(incidents),
        awaiting_review=awaiting,
        investigated_count=investigated,
        total_ai_investigations=db.count_ai_investigations(),
    )


def get_incident_detail(incident_id: str) -> IncidentDetailResponse:
    """Return full deterministic evidence and any cached report for an incident."""
    payload = get_incident_with_evidence(incident_id)
    if payload is None:
        raise IncidentNotFoundError(f"Incident '{incident_id}' was not found.")
    return IncidentDetailResponse(**payload)


def investigate_incident(
    incident_id: str,
    *,
    refresh: bool = False,
    config: AIConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> IncidentDetailResponse:
    """Generate or return a cached AI investigation report for a correlated incident."""
    payload = get_incident_with_evidence(incident_id)
    if payload is None:
        raise IncidentNotFoundError(f"Incident '{incident_id}' was not found.")

    incident = payload["incident"]
    if not refresh and incident.report is not None:
        return IncidentDetailResponse(**payload)

    cfg = config or get_ai_config()
    evidence = {
        "dataset_context": "NSL-KDD dataset replay; SQLite simulated enforcement (no host firewall edits).",
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "src_ip": incident.src_ip,
            "attack_category": incident.attack_category,
            "severity": incident.severity,
            "detection_sources": incident.detection_sources,
            "alert_count": incident.alert_count,
            "first_seen": incident.first_seen,
            "last_seen": incident.last_seen,
        },
        "policy_context": payload["policy_context"],
        "related_alerts": payload["related_alerts"],
        "recent_flows_for_source_ip": payload["related_flows"],
    }

    report = generate_structured(
        system_prompt=INCIDENT_INVESTIGATION_SYSTEM_PROMPT,
        user_content=serialize_evidence_envelope(evidence),
        response_model=IncidentInvestigationReport,
        config=cfg,
        max_tokens=2048,
        transport=transport,
    )

    now_iso = db.to_iso(db.utc_now())
    db.save_ai_investigation(
        investigation_id=f"inv-{incident_id}",
        target_type="incident",
        target_id=incident_id,
        report_json=json.dumps(report.model_dump(), ensure_ascii=True),
        provider=cfg.provider,
        model=cfg.model,
        status="completed",
        ts=now_iso,
    )
    db.mark_ai_incident_investigated(incident_id, updated_at=now_iso)

    refreshed = get_incident_with_evidence(incident_id)
    assert refreshed is not None
    refreshed["cached"] = False
    return IncidentDetailResponse(**refreshed)


def get_ai_status_overview(config: AIConfig | None = None) -> AIStatusResponse:
    """Return safe AI config readiness + stored SQLite investigation overview (no LLM calls)."""
    cfg = config or get_ai_config()
    incidents = sync_and_list_incidents(limit=100)
    investigated_incidents = sum(1 for item in incidents if item.status == "investigated")
    awaiting_review = len(incidents) - investigated_incidents

    recent_rows = db.list_ai_investigations(limit=6)
    previews: list[RecentInvestigationPreview] = []
    for row in recent_rows:
        target_type = "incident" if row["target_type"] == "incident" else "alert"
        title = f"{target_type.capitalize()} {row['target_id']}"
        summary = ""
        try:
            if target_type == "incident":
                parsed_inc = IncidentInvestigationReport.model_validate_json(
                    row["report_json"]
                )
                title = parsed_inc.incident_title
                summary = parsed_inc.summary
            else:
                parsed_alert = AlertExplanationReport.model_validate_json(
                    row["report_json"]
                )
                title = f"Alert #{row['target_id']} Explanation"
                summary = parsed_alert.summary
        except Exception:
            summary = "Saved AI report available."

        previews.append(
            RecentInvestigationPreview(
                investigation_id=row["id"],
                target_type=target_type,
                target_id=row["target_id"],
                title=title[:140],
                summary=summary[:260],
                provider=row["provider"],
                model=row["model"],
                created_at=row["updated_at"],
            )
        )

    safe = cfg.safe_metadata()
    return AIStatusResponse(
        configured=bool(safe["configured"]),
        provider=str(safe["provider"]),
        model=str(safe["model"]),
        base_url=str(safe["base_url"]),
        total_investigations=db.count_ai_investigations(),
        total_incidents=len(incidents),
        investigated_incidents=investigated_incidents,
        awaiting_review_incidents=awaiting_review,
        recent_investigations=previews,
    )
