"""Configurable LLM provider HTTP client with bounded retries and strict JSON validation."""

from __future__ import annotations

import json
import re
import time
from typing import TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from backend.ai.config import AIConfig, get_ai_config

ModelT = TypeVar("ModelT", bound=BaseModel)

_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


class AIProviderError(RuntimeError):
    """Base error for LLM provider failures (HTTP 502/503/429 mapped cleanly)."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


class AIUnavailableError(AIProviderError):
    """Raised when AI provider is unconfigured, unreachable, or times out."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=503)


class AIRateLimitError(AIProviderError):
    """Raised when provider returns HTTP 429 rate limit or quota exhaustion."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=429)


class AIMalformedOutputError(AIProviderError):
    """Raised when provider returns non-JSON or fails Pydantic schema validation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=502)


def _extract_json_object(raw_text: str) -> dict[str, object]:
    """Parse raw JSON text or extract a JSON object from fenced markdown safely."""
    text = raw_text.strip()
    if not text:
        raise AIMalformedOutputError("LLM returned an empty response body.")

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    fence_match = _CODE_FENCE_RE.search(text)
    if fence_match:
        inner = fence_match.group(1).strip()
        try:
            parsed = json.loads(inner)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidate = text[start : end + 1]
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError as exc:
            raise AIMalformedOutputError(
                f"LLM output was not valid JSON: {exc.msg}"
            ) from exc

    raise AIMalformedOutputError("LLM output did not contain a valid JSON object.")


def _sanitize_error_detail(response: httpx.Response) -> str:
    """Extract safe error detail from HTTP response without exposing credentials."""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            err = payload.get("error")
            if isinstance(err, dict) and err.get("message"):
                return str(err["message"])[:240]
            if payload.get("detail"):
                return str(payload["detail"])[:240]
    except Exception:
        pass
    return f"HTTP {response.status_code}"


def call_chat_completion(
    *,
    system_prompt: str,
    user_content: str,
    config: AIConfig | None = None,
    max_tokens: int = 1200,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """Invoke the configured OpenAI-compatible chat completions endpoint with retries."""
    cfg = config or get_ai_config()
    if not cfg.is_configured:
        raise AIUnavailableError(
            "AI provider is not configured. Set AI_PROVIDER, AI_API_KEY, AI_MODEL, and AI_BASE_URL in .env."
        )

    endpoint = f"{cfg.base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {cfg.api_key}",
        "Content-Type": "application/json",
    }
    payload: dict[str, object] = {
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
        "temperature": 0.1,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"},
    }

    last_error: AIProviderError | None = None
    attempts = cfg.max_retries + 1

    with httpx.Client(timeout=cfg.timeout, transport=transport) as client:
        for attempt in range(attempts):
            try:
                response = client.post(endpoint, headers=headers, json=payload)
            except httpx.TimeoutException as exc:
                last_error = AIUnavailableError(
                    f"AI provider '{cfg.provider}' timed out after {cfg.timeout:.0f}s."
                )
                if attempt < attempts - 1:
                    time.sleep(min(0.5 * (attempt + 1), 1.5))
                    continue
                raise last_error from exc
            except httpx.HTTPError as exc:
                last_error = AIUnavailableError(
                    f"AI provider '{cfg.provider}' connection error: {type(exc).__name__}"
                )
                if attempt < attempts - 1:
                    time.sleep(min(0.5 * (attempt + 1), 1.5))
                    continue
                raise last_error from exc

            if response.status_code == 200:
                try:
                    data = response.json()
                    content = data["choices"][0]["message"]["content"]
                except (ValueError, KeyError, IndexError, TypeError) as exc:
                    raise AIMalformedOutputError(
                        "AI provider response lacked expected completion payload."
                    ) from exc
                if not isinstance(content, str) or not content.strip():
                    finish_reason = data["choices"][0].get("finish_reason")
                    if finish_reason == "length":
                        raise AIMalformedOutputError(
                            "AI provider truncated output before completing JSON response."
                        )
                    raise AIMalformedOutputError(
                        "AI provider completion content was empty or not text."
                    )
                return content

            detail = _sanitize_error_detail(response)
            if response.status_code == 429:
                last_error = AIRateLimitError(
                    f"AI provider '{cfg.provider}' rate limit / quota exceeded ({detail})."
                )
                if attempt < attempts - 1:
                    time.sleep(min(0.8 * (attempt + 1), 2.0))
                    continue
                raise last_error

            if response.status_code in (401, 403):
                raise AIUnavailableError(
                    f"AI provider '{cfg.provider}' authentication failed ({detail}). Check .env credentials."
                )

            if response.status_code >= 500:
                last_error = AIUnavailableError(
                    f"AI provider '{cfg.provider}' service unavailable ({detail})."
                )
                if attempt < attempts - 1:
                    time.sleep(min(0.5 * (attempt + 1), 1.5))
                    continue
                raise last_error

            raise AIProviderError(
                f"AI provider '{cfg.provider}' rejected request ({detail}).",
                status_code=502,
            )

    assert last_error is not None
    raise last_error


def generate_structured(
    *,
    system_prompt: str,
    user_content: str,
    response_model: type[ModelT],
    config: AIConfig | None = None,
    max_tokens: int = 1200,
    transport: httpx.BaseTransport | None = None,
) -> ModelT:
    """Call the LLM provider, parse JSON, and validate output with Pydantic."""
    raw_text = call_chat_completion(
        system_prompt=system_prompt,
        user_content=user_content,
        config=config,
        max_tokens=max_tokens,
        transport=transport,
    )
    parsed = _extract_json_object(raw_text)
    try:
        return response_model.model_validate(parsed)
    except ValidationError as exc:
        raise AIMalformedOutputError(
            f"AI output failed schema validation: {exc.errors()[0].get('msg', 'invalid schema')}"
        ) from exc
