"""AI provider configuration loaded safely from environment variables and .env."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_PROVIDER = "groq"
DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_TIMEOUT_SECONDS = 45.0
DEFAULT_MAX_RETRIES = 2

_PLACEHOLDER_KEYS = {"", "your_api_key_here", "replace_me", "changeme"}


def _load_env_once() -> None:
    """Load variables from project .env without overriding explicit env vars."""
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path, override=False)


def _parse_timeout(raw: str | None) -> float:
    if not raw:
        return DEFAULT_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS
    return max(5.0, min(value, 120.0))


def _parse_retries(raw: str | None) -> int:
    if not raw:
        return DEFAULT_MAX_RETRIES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_RETRIES
    return max(0, min(value, 3))


@dataclass(frozen=True)
class AIConfig:
    """Resolved AI configuration (secret api_key must never be serialized to logs/UI)."""

    provider: str
    api_key: str
    model: str
    base_url: str
    timeout: float
    max_retries: int

    @property
    def is_configured(self) -> bool:
        """Return True when a non-placeholder API key and model are configured."""
        return (
            self.api_key.strip() not in _PLACEHOLDER_KEYS
            and bool(self.model.strip())
            and bool(self.base_url.strip())
        )

    def safe_metadata(self) -> dict[str, object]:
        """Return non-secret configuration details safe for API responses and logs."""
        return {
            "configured": self.is_configured,
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "timeout": self.timeout,
            "max_retries": self.max_retries,
        }


def get_ai_config() -> AIConfig:
    """Resolve current AI configuration from environment variables and .env."""
    _load_env_once()

    raw_provider = os.getenv("AI_PROVIDER", "").strip().lower()
    raw_api_key = os.getenv("AI_API_KEY", "").strip()
    groq_fallback_key = os.getenv("GROQ_API_KEY", "").strip()

    if not raw_provider:
        raw_provider = DEFAULT_PROVIDER if (raw_api_key or groq_fallback_key) else DEFAULT_PROVIDER

    api_key = raw_api_key or (groq_fallback_key if raw_provider == "groq" else "")

    raw_model = os.getenv("AI_MODEL", "").strip()
    model = raw_model or (DEFAULT_GROQ_MODEL if raw_provider == "groq" else "")

    raw_base_url = os.getenv("AI_BASE_URL", "").strip().rstrip("/")
    base_url = raw_base_url or (DEFAULT_GROQ_BASE_URL if raw_provider == "groq" else "")

    timeout = _parse_timeout(os.getenv("AI_TIMEOUT"))
    max_retries = _parse_retries(os.getenv("AI_MAX_RETRIES"))

    return AIConfig(
        provider=raw_provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
        timeout=timeout,
        max_retries=max_retries,
    )
