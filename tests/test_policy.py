"""Unit tests for backend.policy."""

import sys
from pathlib import Path

import pytest

# Ensure project root is on sys.path when invoked via `pytest tests/test_policy.py`.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.policy import BLOCK_THRESHOLD, FLAG_THRESHOLD, decide


def test_threshold_constants() -> None:
    """Default policy thresholds match PROJECT_SPEC.md Section 6.3."""
    assert BLOCK_THRESHOLD == 0.95
    assert FLAG_THRESHOLD == 0.70


@pytest.mark.parametrize("confidence", [0.0, 0.50, 0.70, 0.95, 1.0])
def test_normal_always_allowed(confidence: float) -> None:
    """Normal traffic is always allowed with no severity regardless of confidence."""
    assert decide("Normal", confidence) == ("allowed", None)


@pytest.mark.parametrize(
    ("label", "expected_severity"),
    [
        ("DoS", "high"),
        ("Probe", "medium"),
        ("R2L", "high"),
        ("U2R", "critical"),
    ],
)
def test_attack_classes_and_severities(label: str, expected_severity: str) -> None:
    """Every attack class maps to its contracted severity across actions."""
    assert decide(label, 0.99) == ("blocked", expected_severity)
    assert decide(label, 0.80) == ("flagged", expected_severity)
    assert decide(label, 0.50) == ("logged", expected_severity)


def test_exact_thresholds_and_boundaries() -> None:
    """Verify exact boundary values 0.95, 0.949, 0.70, and 0.699."""
    assert decide("DoS", 0.95) == ("blocked", "high")
    assert decide("DoS", 0.949) == ("flagged", "high")
    assert decide("DoS", 0.70) == ("flagged", "high")
    assert decide("DoS", 0.699) == ("logged", "high")

    assert decide("U2R", 0.95) == ("blocked", "critical")
    assert decide("U2R", 0.949) == ("flagged", "critical")
    assert decide("Probe", 0.70) == ("flagged", "medium")
    assert decide("Probe", 0.699) == ("logged", "medium")


@pytest.mark.parametrize("bad_label", ["", "normal", "Unknown", "DDoS"])
def test_invalid_label_raises(bad_label: str) -> None:
    """Unknown or improperly cased labels raise ValueError."""
    with pytest.raises(ValueError, match="Unknown label"):
        decide(bad_label, 0.90)


@pytest.mark.parametrize("bad_confidence", [-0.01, 1.01])
def test_invalid_confidence_raises(bad_confidence: float) -> None:
    """Out-of-range confidence values raise ValueError."""
    with pytest.raises(ValueError, match="Confidence must be between 0.0 and 1.0"):
        decide("DoS", bad_confidence)
