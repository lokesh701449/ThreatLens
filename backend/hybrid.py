"""Hybrid Random Forest + Autoencoder detection decision engine."""

from __future__ import annotations

from dataclasses import dataclass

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


def evaluate_hybrid(
    rf_label: str,
    rf_confidence: float,
    anomaly_score: float | None,
    is_anomalous: bool,
    ae_threshold: float | None = None,
    ae_available: bool = True,
    ae_error: str | None = None,
) -> HybridDecision:
    """Combine primary Random Forest policy with secondary Autoencoder anomaly score.

    Safety invariants:
    - Random Forest remains the primary classifier and retains existing thresholds.
    - Autoencoder alone can flag suspicious Normal traffic for investigation, but
      never automatically blocks an IP and never upgrades RF actions to 'blocked'.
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
                f"Random Forest classified as Normal ({rf_confidence:.1%}); {ae_note}."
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
                "Flagged for investigation without automatic blocking."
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
                f"Random Forest classified as {rf_label} ({rf_confidence:.1%}); {ae_note}."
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
            f"Random Forest classified as {rf_label} ({rf_confidence:.1%}) and {ae_note}."
        ),
        create_alert=rf_action in ("flagged", "blocked") and rf_severity is not None,
    )
