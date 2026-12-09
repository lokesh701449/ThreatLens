"""Pydantic schemas validating all ThreatLens AI inputs, outputs, and API responses."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


def _clean_string_list(values: list[str], max_items: int = 12) -> list[str]:
    """Strip whitespace, drop blanks, and bound list length."""
    cleaned: list[str] = []
    for item in values:
        text = str(item).strip()
        if text:
            cleaned.append(text[:600])
        if len(cleaned) >= max_items:
            break
    return cleaned


class AlertExplanationReport(BaseModel):
    """Strict structured output validated from LLM responses for alert explanations."""

    summary: str = Field(..., min_length=1, max_length=2000)
    attack_explanation: str = Field(..., min_length=1, max_length=2500)
    detection_reason: str = Field(..., min_length=1, max_length=2000)
    evidence: list[str] = Field(default_factory=list)
    risk_assessment: str = Field(..., min_length=1, max_length=2000)
    recommended_actions: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    confidence_note: str = Field(..., min_length=1, max_length=1500)

    @field_validator("evidence", "recommended_actions", "limitations", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return _clean_string_list([value])
        if isinstance(value, list):
            return _clean_string_list([str(v) for v in value])
        raise ValueError("Expected list of strings.")


class AlertExplanationResponse(BaseModel):
    """HTTP response envelope returned by POST /ai/explain-alert/{alert_id}."""

    investigation_id: str
    alert_id: int
    provider: str
    model: str
    cached: bool
    created_at: str
    alert_snapshot: dict[str, Any]
    policy_context: dict[str, Any]
    explanation: AlertExplanationReport


class IncidentInvestigationReport(BaseModel):
    """Strict structured output validated from LLM responses for incident reports."""

    incident_title: str = Field(..., min_length=1, max_length=300)
    summary: str = Field(..., min_length=1, max_length=2500)
    suspected_attack_category: str = Field(..., min_length=1, max_length=120)
    supporting_evidence: list[str] = Field(default_factory=list)
    timeline: list[str] = Field(default_factory=list)
    risk_assessment: str = Field(..., min_length=1, max_length=2000)
    recommended_steps: list[str] = Field(default_factory=list)
    uncertainties_and_limitations: list[str] = Field(default_factory=list)

    @field_validator(
        "supporting_evidence",
        "timeline",
        "recommended_steps",
        "uncertainties_and_limitations",
        mode="before",
    )
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return _clean_string_list([value])
        if isinstance(value, list):
            return _clean_string_list([str(v) for v in value], max_items=15)
        raise ValueError("Expected list of strings.")


class IncidentSummaryItem(BaseModel):
    """Correlated security incident summary plus optional persisted AI investigation."""

    id: str
    correlation_key: str
    title: str
    src_ip: str
    attack_category: str
    severity: str
    detection_sources: list[str]
    alert_ids: list[int]
    alert_count: int
    first_seen: str
    last_seen: str
    status: Literal["open", "investigated"]
    updated_at: str
    report: IncidentInvestigationReport | None = None
    provider: str | None = None
    model: str | None = None
    investigated_at: str | None = None


class IncidentDetailResponse(BaseModel):
    """Detailed correlated incident view returned by GET /ai/incidents/{incident_id}."""

    incident: IncidentSummaryItem
    related_alerts: list[dict[str, Any]]
    related_flows: list[dict[str, Any]]
    policy_context: dict[str, Any]
    cached: bool = False


class IncidentListResponse(BaseModel):
    """Response returned by GET /ai/incidents."""

    incidents: list[IncidentSummaryItem]
    total_incidents: int
    awaiting_review: int
    investigated_count: int
    total_ai_investigations: int


class ChatHistoryTurn(BaseModel):
    """Single historical message turn passed by the dashboard chat panel."""

    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=1500)


class ChatRequest(BaseModel):
    """Request payload for POST /ai/chat."""

    question: str = Field(..., min_length=1, max_length=1000)
    history: list[ChatHistoryTurn] = Field(default_factory=list, max_length=6)

    @field_validator("question")
    @classmethod
    def _clean_question(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Question must not be empty.")
        return cleaned


class ChatAssistantReport(BaseModel):
    """Strict structured output validated from LLM responses for security chat."""

    answer: str = Field(..., min_length=1, max_length=3000)
    observed_facts: list[str] = Field(default_factory=list)
    interpretations: list[str] = Field(default_factory=list)
    referenced_entities: list[str] = Field(default_factory=list)
    data_gaps: list[str] = Field(default_factory=list)

    @field_validator(
        "observed_facts",
        "interpretations",
        "referenced_entities",
        "data_gaps",
        mode="before",
    )
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return _clean_string_list([value])
        if isinstance(value, list):
            return _clean_string_list([str(v) for v in value], max_items=12)
        raise ValueError("Expected list of strings.")


class ChatResponse(BaseModel):
    """Response returned by POST /ai/chat."""

    provider: str
    model: str
    timestamp: str
    answer: str
    observed_facts: list[str]
    interpretations: list[str]
    referenced_entities: list[str]
    data_gaps: list[str]


class RecentInvestigationPreview(BaseModel):
    """Compact summary item shown in the AI Security Analyst overview."""

    investigation_id: str
    target_type: Literal["alert", "incident"]
    target_id: str
    title: str
    summary: str
    provider: str
    model: str
    created_at: str


class AIStatusResponse(BaseModel):
    """Non-secret AI readiness and stored investigation overview (GET /ai/status)."""

    configured: bool
    provider: str
    model: str
    base_url: str
    total_investigations: int
    total_incidents: int
    investigated_incidents: int
    awaiting_review_incidents: int
    recent_investigations: list[RecentInvestigationPreview]
