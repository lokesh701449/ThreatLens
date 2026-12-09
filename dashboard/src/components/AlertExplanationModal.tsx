import {
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import type { AlertExplanationResponse, AlertItem } from "../api/types";

interface AlertExplanationModalProps {
  open: boolean;
  alert: AlertItem | null;
  loading: boolean;
  error: string | null;
  data: AlertExplanationResponse | null;
  onClose: () => void;
  onRegenerate: (alertId: number) => void;
}

/** Modal presenting grounded AI alert explanation while preserving advisory-only separation. */
export function AlertExplanationModal({
  open,
  alert,
  loading,
  error,
  data,
  onClose,
  onRegenerate,
}: AlertExplanationModalProps) {
  if (!open || !alert) {
    return null;
  }

  const exp = data?.explanation ?? null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ai-alert-modal-title"
    >
      <div className="modal-card ai-modal-card">
        <div className="ai-modal-header">
          <div className="modal-header" style={{ marginBottom: 0 }}>
            <span className="modal-icon ai-modal-icon" aria-hidden="true">
              <Sparkles size={18} />
            </span>
            <div>
              <h2 id="ai-alert-modal-title" className="modal-title">
                AI Alert Explanation #{alert.id}
              </h2>
              <p className="ai-modal-subtitle">
                <span className="mono-cell">{alert.src_ip}</span> &middot;{" "}
                {alert.attack_type} ({(alert.confidence * 100).toFixed(1)}%) &middot;
                Severity: {alert.severity}
              </p>
            </div>
          </div>

          <div className="ai-modal-top-actions">
            {data && !loading && (
              <button
                type="button"
                className="controls-secondary-btn"
                onClick={() => onRegenerate(alert.id)}
              >
                <RefreshCw size={13} />
                <span>Regenerate</span>
              </button>
            )}
            <button
              type="button"
              className="ai-close-btn"
              onClick={onClose}
              aria-label="Close alert explanation"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="ai-advisory-note">
          <ShieldAlert size={14} />
          <span>
            Advisory AI analysis grounded in SQLite evidence only. AI never modifies
            blocklists, allowlists, thresholds, or firewall rules automatically.
          </span>
        </div>

        {loading && (
          <div className="panel-empty" role="status">
            Querying configured AI Security Analyst for Alert #{alert.id}...
          </div>
        )}

        {!loading && error && (
          <div className="table-error" role="alert">
            <AlertCircle size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
            {error}
          </div>
        )}

        {!loading && exp && data && (
          <div className="ai-report-scroll">
            <div className="ai-meta-strip">
              <span>
                Provider: <strong>{data.provider}</strong> ({data.model})
              </span>
              <span>
                Source: <strong>{data.cached ? "Cached SQLite Report" : "Fresh Generation"}</strong>
              </span>
              {typeof data.policy_context?.effective_precedence_summary === "string" && (
                <span>
                  Policy: <strong>{data.policy_context.effective_precedence_summary}</strong>
                </span>
              )}
            </div>

            <div className="ai-section-block">
              <h3>Summary</h3>
              <p>{exp.summary}</p>
            </div>

            <div className="ai-two-col">
              <div className="ai-section-block">
                <h3>Attack Explanation (Model Hypothesis)</h3>
                <p>{exp.attack_explanation}</p>
              </div>
              <div className="ai-section-block">
                <h3>Detection Reason</h3>
                <p>{exp.detection_reason}</p>
              </div>
            </div>

            <div className="ai-two-col">
              <div className="ai-section-block is-facts">
                <h3>
                  <CheckCircle2 size={14} />
                  <span>Observed Database Evidence</span>
                </h3>
                {exp.evidence.length > 0 ? (
                  <ul className="ai-bullet-list">
                    {exp.evidence.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="ai-muted">No discrete evidence items returned.</p>
                )}
              </div>

              <div className="ai-section-block">
                <h3>Risk Assessment &amp; Confidence Note</h3>
                <p>{exp.risk_assessment}</p>
                <p className="ai-confidence-callout">{exp.confidence_note}</p>
              </div>
            </div>

            <div className="ai-two-col">
              <div className="ai-section-block is-actions">
                <h3>Recommended Actions (Advisory Only)</h3>
                {exp.recommended_actions.length > 0 ? (
                  <ul className="ai-bullet-list">
                    {exp.recommended_actions.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="ai-muted">No recommended actions provided.</p>
                )}
              </div>

              <div className="ai-section-block is-limitations">
                <h3>Uncertainties &amp; Limitations</h3>
                {exp.limitations.length > 0 ? (
                  <ul className="ai-bullet-list">
                    {exp.limitations.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="ai-muted">None listed.</p>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
