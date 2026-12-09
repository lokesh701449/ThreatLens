"""Hybrid Random Forest + Autoencoder + Administrator Policy decision engine.

Centralized policy precedence:
1. Explicit manual administrator block (always drops, overrides allowlist).
2. Explicit administrator allowlist (overrides automatic ML blocks/flags).
3. Automatic ML decision (pre-existing auto block or RF + AE hybrid evaluation).
4. Default processing.

Monitor-only is an observation flag and does not block or override allow/block.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from backend.policy import decide

ANOMALY_ALERT_TYPE = "Suspicious Anomaly"
ANOMALY_INVESTIGATION_SEVERITY = "medium"


@dataclass(frozen=True)
class HybridDecision:
    """Unified classification, anomaly, policy action, and explanation result."""

    predicted_class: str
    is_attack: bool
    confidence: float
    anomaly_score: float | None
    is_anomalous: bool
    action: str
    severity: str | None
    detection_status: str
    detection_source: str
    detection_reason: str
    create_alert: bool


@dataclass(frozen=True)
class PreInferenceAction:
    """Pre-inference short-circuit decision returned when an IP is blocked."""

    should_drop: bool
    detection_status: str
    detection_source: str
    detection_reason: str


def check_pre_inference_policy(
    policy_state: dict[str, dict[str, Any] | None],
) -> PreInferenceAction:
    """Apply policy precedence 1-3 prior to ML inference.

    1. Explicit manual block -> drop immediately (even if allowlist exists).
    2. Explicit allowlist -> bypass any stale auto block so traffic can proceed.
    3. Active automatic ML block -> drop immediately.
    """
    manual_block = policy_state.get("manual_block")
    allowlist = policy_state.get("allowlist")
    auto_block = policy_state.get("auto_block")
    monitored = policy_state.get("monitor") is not None

    if manual_block is not None:
        reason = manual_block.get("reason") or "Manual administrator block"
        extras = []
        if allowlist is not None:
            extras.append("precedence over active allowlist")
        if monitored:
            extras.append("Monitor-only active")
        suffix = f" [{'; '.join(extras)}]" if extras else ""
        return PreInferenceAction(
            should_drop=True,
            detection_status="Blocked by manual administrator policy",
            detection_source="Manual Block",
            detection_reason=f"Source IP blocked by manual policy ({reason}); skipped ML inference.{suffix}",
        )

    if allowlist is not None:
        return PreInferenceAction(
            should_drop=False,
            detection_status="Allowlisted",
            detection_source="Allowlist",
            detection_reason="Allowlisted source IP proceeds to inspection without auto-blocking.",
        )

    if auto_block is not None:
        reason = auto_block.get("reason") or "Automatic blocklist"
        suffix = " [Monitor-only active]" if monitored else ""
        return PreInferenceAction(
            should_drop=True,
            detection_status="Dropped by active blocklist",
            detection_source="none",
            detection_reason=f"Source IP is actively blocked ({reason}); skipped ML inference.{suffix}",
        )

    return PreInferenceAction(
        should_drop=False,
        detection_status="",
        detection_source="none",
        detection_reason="",
    )


def evaluate_hybrid(
    rf_label: str,
    rf_confidence: float,
    anomaly_score: float | None,
    is_anomalous: bool,
    ae_threshold: float | None = None,
    ae_available: bool = True,
    ae_error: str | None = None,
    policy_state: dict[str, dict[str, Any] | None] | None = None,
) -> HybridDecision:
    """Combine primary RF policy, secondary AE score, and manual Traffic Controls.

    Safety invariants:
    - Random Forest remains the primary classifier and retains existing thresholds.
    - Autoencoder alone can flag suspicious Normal traffic for investigation, but
      never automatically blocks an IP and never upgrades RF actions to 'blocked'.
    - Explicit allowlist overrides automatic ML blocking decisions.
    - Monitor-only observes without blocking or suppressing classification metadata.
    """
    rf_action, rf_severity = decide(rf_label, rf_confidence)
    is_attack = rf_label != "Normal"

    if not ae_available or ae_error is not None or anomaly_score is None:
        effective_anomalous = False
        ae_note = (
            f"Autoencoder inference failed ({ae_error})"
            if ae_error
            else "Autoencoder unavailable"
        )
    else:
        effective_anomalous = bool(is_anomalous)
        thresh_txt = f"{ae_threshold:.4f}" if ae_threshold is not None else "threshold"
        ae_note = (
            f"Autoencoder MSE {anomaly_score:.4f} > {thresh_txt}"
            if effective_anomalous
            else f"Autoencoder MSE {anomaly_score:.4f} <= {thresh_txt}"
        )

    allowlist = policy_state.get("allowlist") if policy_state else None
    monitored = bool(policy_state and policy_state.get("monitor") is not None)
    monitor_suffix = " [Monitor-only active]" if monitored else ""

    # Rule 2 precedence: explicit allowlist overrides automatic ML blocking/flagging.
    if allowlist is not None:
        allow_reason = allowlist.get("reason") or "Trusted IP"
        if is_attack or effective_anomalous:
            detail = (
                f"Explicit allowlist ({allow_reason}) overrode ML policy "
                f"({rf_label} at {rf_confidence:.1%}, {ae_note}).{monitor_suffix}"
            )
            status = "Allowed by administrator allowlist (ML alert overridden)"
        else:
            detail = (
                f"Allowed by administrator allowlist ({allow_reason}); "
                f"RF Normal ({rf_confidence:.1%}), {ae_note}.{monitor_suffix}"
            )
            status = "Allowed by administrator allowlist"
        return HybridDecision(
            predicted_class=rf_label,
            is_attack=is_attack,
            confidence=rf_confidence,
            anomaly_score=anomaly_score,
            is_anomalous=effective_anomalous,
            action="allowed",
            severity=None,
            detection_status=status,
            detection_source="Allowlist",
            detection_reason=detail,
            create_alert=False,
        )

    if not is_attack and not effective_anomalous:
        return HybridDecision(
            predicted_class=rf_label,
            is_attack=False,
            confidence=rf_confidence,
            anomaly_score=anomaly_score,
            is_anomalous=False,
            action=rf_action,
            severity=None,
            detection_status="Normal",
            detection_source="none",
            detection_reason=(
                f"Random Forest classified as Normal ({rf_confidence:.1%}); {ae_note}.{monitor_suffix}"
            ),
            create_alert=False,
        )

    if not is_attack and effective_anomalous:
        return HybridDecision(
            predicted_class=rf_label,
            is_attack=False,
            confidence=rf_confidence,
            anomaly_score=anomaly_score,
            is_anomalous=True,
            action="flagged",
            severity=ANOMALY_INVESTIGATION_SEVERITY,
            detection_status="Suspicious anomaly — flag for investigation",
            detection_source="Autoencoder",
            detection_reason=(
                f"Random Forest predicted Normal ({rf_confidence:.1%}), but {ae_note}. "
                f"Flagged for investigation without automatic blocking.{monitor_suffix}"
            ),
            create_alert=True,
        )

    if is_attack and not effective_anomalous:
        return HybridDecision(
            predicted_class=rf_label,
            is_attack=True,
            confidence=rf_confidence,
            anomaly_score=anomaly_score,
            is_anomalous=False,
            action=rf_action,
            severity=rf_severity,
            detection_status="Attack detected by classifier",
            detection_source="Random Forest",
            detection_reason=(
                f"Random Forest classified as {rf_label} ({rf_confidence:.1%}); {ae_note}.{monitor_suffix}"
            ),
            create_alert=rf_action in ("flagged", "blocked") and rf_severity is not None,
        )

    # Both Random Forest and Autoencoder detected suspicious activity.
    return HybridDecision(
        predicted_class=rf_label,
        is_attack=True,
        confidence=rf_confidence,
        anomaly_score=anomaly_score,
        is_anomalous=True,
        action=rf_action,
        severity=rf_severity,
        detection_status="Attack detected with additional anomaly evidence",
        detection_source="Both",
        detection_reason=(
            f"Random Forest classified as {rf_label} ({rf_confidence:.1%}) and {ae_note}.{monitor_suffix}"
        ),
        create_alert=rf_action in ("flagged", "blocked") and rf_severity is not None,
    )
