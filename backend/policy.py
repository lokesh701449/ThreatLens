"""Policy engine deciding action and severity from model predictions."""

import os

# Confidence thresholds (can be overridden via environment variables; Section 6.6).
BLOCK_THRESHOLD: float = float(os.getenv("BLOCK_THRESHOLD", "0.95"))
FLAG_THRESHOLD: float = float(os.getenv("FLAG_THRESHOLD", "0.70"))

# Severity assigned to each attack class (Section 6.3).
SEVERITY_BY_CLASS: dict[str, str] = {
    "DoS": "high",
    "Probe": "medium",
    "R2L": "high",
    "U2R": "critical",
}


def decide(label: str, confidence: float) -> tuple[str, str | None]:
    """Return (action, severity) for a predicted class label and confidence.

    Rules:
    - Normal -> ("allowed", None)
    - Attack with confidence >= BLOCK_THRESHOLD (0.95) -> ("blocked", severity)
    - Attack with FLAG_THRESHOLD (0.70) <= confidence < 0.95 -> ("flagged", severity)
    - Attack with confidence < 0.70 -> ("logged", severity)
    """
    if not 0.0 <= confidence <= 1.0:
        raise ValueError(f"Confidence must be between 0.0 and 1.0, got {confidence}")

    if label == "Normal":
        return ("allowed", None)

    if label not in SEVERITY_BY_CLASS:
        raise ValueError(f"Unknown label: {label!r}")

    severity = SEVERITY_BY_CLASS[label]

    if confidence >= BLOCK_THRESHOLD:
        return ("blocked", severity)
    if confidence >= FLAG_THRESHOLD:
        return ("flagged", severity)
    return ("logged", severity)
