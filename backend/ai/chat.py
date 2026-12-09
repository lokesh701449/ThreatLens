"""Controlled natural-language Security Assistant grounded in read-only SQLite data."""

from __future__ import annotations

import httpx

from backend import db
from backend.ai.config import AIConfig, get_ai_config
from backend.ai.context_builder import build_chat_context, sanitize_untrusted_text
from backend.ai.prompts import SECURITY_CHAT_SYSTEM_PROMPT, serialize_evidence_envelope
from backend.ai.provider import generate_structured
from backend.ai.schemas import ChatAssistantReport, ChatRequest, ChatResponse


def answer_security_question(
    request: ChatRequest,
    *,
    config: AIConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> ChatResponse:
    """Answer an analyst question using bounded read-only SQLite context (never raw SQL)."""
    evidence = build_chat_context(request.question)
    sanitized_history = [
        {
            "role": turn.role,
            "content": sanitize_untrusted_text(turn.content, max_len=400),
        }
        for turn in request.history[-6:]
    ]

    envelope = {
        "analyst_question": sanitize_untrusted_text(request.question, max_len=600),
        "prior_session_turns": sanitized_history,
        "database_evidence": evidence,
    }

    cfg = config or get_ai_config()
    parsed = generate_structured(
        system_prompt=SECURITY_CHAT_SYSTEM_PROMPT,
        user_content=serialize_evidence_envelope(envelope),
        response_model=ChatAssistantReport,
        config=cfg,
        max_tokens=2048,
        transport=transport,
    )

    return ChatResponse(
        provider=cfg.provider,
        model=cfg.model,
        timestamp=db.to_iso(db.utc_now()),
        answer=parsed.answer,
        observed_facts=parsed.observed_facts,
        interpretations=parsed.interpretations,
        referenced_entities=parsed.referenced_entities,
        data_gaps=parsed.data_gaps,
    )
