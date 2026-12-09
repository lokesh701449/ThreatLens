import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertCircle,
  Bot,
  CheckCircle2,
  Clock,
  FileSearch,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import {
  getAIIncidentDetail,
  investigateAIIncident,
  sendAIChat,
} from "../api/client";
import type {
  AIStatusResponse,
  ChatHistoryTurn,
  ChatResponse,
  IncidentDetailResponse,
  IncidentListResponse,
} from "../api/types";

interface AISecurityAnalystProps {
  aiStatus: AIStatusResponse | null;
  incidentsData: IncidentListResponse | null;
  loading: boolean;
  error: string | null;
  globalSearchQuery: string;
  onRefreshAIState: () => Promise<void>;
}

interface ChatSessionMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  payload?: ChatResponse;
}

const SUGGESTED_QUESTIONS: string[] = [
  "Which attack category has the most alerts?",
  "Which IPs are currently blocked, allowlisted, or monitor-only?",
  "Summarize the latest suspicious activity and what I should investigate first.",
  "Explain the difference between Random Forest and Autoencoder detections.",
  "Why was the most active offending IP blocked or flagged?",
];

function formatTs(ts: string | null | undefined): string {
  if (!ts) {
    return "—";
  }
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) {
    return ts;
  }
  return parsed.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function severityClass(severity: string): string {
  const s = severity.toLowerCase();
  if (s === "critical") return "severity-critical";
  if (s === "high") return "severity-high";
  if (s === "medium") return "severity-medium";
  if (s === "low") return "severity-low";
  return "severity-neutral";
}

/** Dedicated AI Security Analyst workspace: Overview, Correlated Incident Investigation, and Controlled Chat. */
export function AISecurityAnalyst({
  aiStatus,
  incidentsData,
  loading,
  error,
  globalSearchQuery,
  onRefreshAIState,
}: AISecurityAnalystProps) {
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [incidentDetail, setIncidentDetail] = useState<IncidentDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [investigating, setInvestigating] = useState<boolean>(false);
  const [incidentError, setIncidentError] = useState<string | null>(null);

  const [chatInput, setChatInput] = useState<string>("");
  const [chatMessages, setChatMessages] = useState<ChatSessionMessage[]>([]);
  const [chatLoading, setChatLoading] = useState<boolean>(false);
  const [chatError, setChatError] = useState<string | null>(null);

  const normalizedQuery = globalSearchQuery.trim().toLowerCase();
  const incidents = useMemo(() => {
    const raw = incidentsData?.incidents ?? [];
    if (!normalizedQuery) {
      return raw;
    }
    return raw.filter(
      (inc) =>
        inc.title.toLowerCase().includes(normalizedQuery) ||
        inc.src_ip.toLowerCase().includes(normalizedQuery) ||
        inc.attack_category.toLowerCase().includes(normalizedQuery) ||
        inc.severity.toLowerCase().includes(normalizedQuery) ||
        inc.status.toLowerCase().includes(normalizedQuery)
    );
  }, [incidentsData?.incidents, normalizedQuery]);

  const loadIncidentDetail = useCallback(async (incidentId: string) => {
    setSelectedIncidentId(incidentId);
    setDetailLoading(true);
    setIncidentError(null);
    try {
      const detail = await getAIIncidentDetail(incidentId);
      setIncidentDetail(detail);
    } catch (err) {
      setIncidentError(
        err instanceof Error ? err.message : `Failed to load incident ${incidentId}`
      );
      setIncidentDetail(null);
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!selectedIncidentId && incidents.length > 0) {
      void loadIncidentDetail(incidents[0].id);
    }
  }, [incidents, selectedIncidentId, loadIncidentDetail]);

  const handleInvestigate = async (incidentId: string, refresh = false) => {
    setInvestigating(true);
    setIncidentError(null);
    try {
      const updated = await investigateAIIncident(incidentId, refresh);
      setIncidentDetail(updated);
      await onRefreshAIState();
    } catch (err) {
      setIncidentError(
        err instanceof Error ? err.message : "AI investigation request failed."
      );
    } finally {
      setInvestigating(false);
    }
  };

  const submitQuestion = async (questionText: string) => {
    const cleaned = questionText.trim();
    if (!cleaned || chatLoading) {
      return;
    }
    const userMsg: ChatSessionMessage = {
      id: `u-${Date.now()}`,
      role: "user",
      content: cleaned,
      timestamp: new Date().toISOString(),
    };
    const priorHistory: ChatHistoryTurn[] = chatMessages.slice(-6).map((m) => ({
      role: m.role,
      content: m.content,
    }));

    setChatMessages((prev) => [...prev, userMsg]);
    setChatInput("");
    setChatError(null);
    setChatLoading(true);

    try {
      const reply = await sendAIChat(cleaned, priorHistory);
      const botMsg: ChatSessionMessage = {
        id: `a-${Date.now()}`,
        role: "assistant",
        content: reply.answer,
        timestamp: reply.timestamp,
        payload: reply,
      };
      setChatMessages((prev) => [...prev, botMsg]);
    } catch (err) {
      setChatError(
        err instanceof Error ? err.message : "Failed to reach AI Security Chat."
      );
    } finally {
      setChatLoading(false);
    }
  };

  const handleChatFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    void submitQuestion(chatInput);
  };

  const totalInvestigations = aiStatus?.total_investigations ?? 0;
  const awaitingReview =
    aiStatus?.awaiting_review_incidents ?? incidentsData?.awaiting_review ?? 0;
  const investigatedCount =
    aiStatus?.investigated_incidents ?? incidentsData?.investigated_count ?? 0;
  const recentInvestigations = aiStatus?.recent_investigations ?? [];

  return (
    <div className="ai-workspace">
      <div className="controls-notice">
        <div className="controls-notice-left">
          <ShieldAlert size={16} />
          <span>
            <strong>Advisory AI Boundary:</strong> Grounded in read-only SQLite evidence
            from NSL-KDD replay traffic. AI cannot alter blocklists, allowlists,
            monitor-only rules, detection thresholds, or firewall settings.
          </span>
        </div>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to load AI overview: {error}
        </div>
      )}

      {/* A. AI Overview */}
      <section className="controls-kpi-grid" aria-label="AI Security Analyst overview">
        <div className="kpi-card">
          <div className="kpi-top">
            <span className="kpi-label">AI Investigations</span>
            <span className="kpi-icon is-indigo">
              <FileSearch size={16} />
            </span>
          </div>
          <div className="kpi-value">{loading && !aiStatus ? "..." : totalInvestigations}</div>
          <div className="kpi-detail">Stored alert &amp; incident reports in SQLite</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span className="kpi-label">Awaiting Review</span>
            <span className="kpi-icon is-amber">
              <Clock size={16} />
            </span>
          </div>
          <div className="kpi-value">{loading && !aiStatus ? "..." : awaitingReview}</div>
          <div className="kpi-detail">Correlated incidents not yet investigated</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span className="kpi-label">Investigated Incidents</span>
            <span className="kpi-icon is-green">
              <CheckCircle2 size={16} />
            </span>
          </div>
          <div className="kpi-value">{loading && !aiStatus ? "..." : investigatedCount}</div>
          <div className="kpi-detail">
            Out of {aiStatus?.total_incidents ?? incidents.length} correlated clusters
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-top">
            <span className="kpi-label">AI Service Status</span>
            <span
              className={`kpi-icon ${aiStatus?.configured ? "is-green" : "is-red"}`}
            >
              <Bot size={16} />
            </span>
          </div>
          <div className="kpi-value" style={{ fontSize: "1.15rem" }}>
            {aiStatus?.configured ? "Ready" : "Key Missing"}
          </div>
          <div className="kpi-detail">
            {aiStatus
              ? `${aiStatus.provider} · ${aiStatus.model}`
              : "Checking configuration..."}
          </div>
        </div>
      </section>

      {/* Recent Investigation Summaries */}
      <section className="panel" aria-labelledby="recent-ai-heading">
        <div className="panel-header">
          <div>
            <h2 id="recent-ai-heading" className="panel-title">
              Recent AI Investigation Summaries
            </h2>
            <p className="panel-subtitle">
              Cached alert explanations and incident reports stored in SQLite
            </p>
          </div>
          <span className="panel-badge">
            <Sparkles size={13} />
            <span>{recentInvestigations.length} saved</span>
          </span>
        </div>

        {recentInvestigations.length === 0 ? (
          <div className="panel-empty">
            No AI investigations saved yet. Explain an alert or investigate an incident below.
          </div>
        ) : (
          <div className="ai-recent-grid">
            {recentInvestigations.map((item) => (
              <div key={item.investigation_id} className="ai-recent-card">
                <div className="ai-recent-top">
                  <span className="policy-badge is-monitor">{item.target_type}</span>
                  <span className="mono-cell ai-muted">{formatTs(item.created_at)}</span>
                </div>
                <div className="ai-recent-title">{item.title}</div>
                <p className="ai-recent-summary">{item.summary}</p>
                <div className="ai-recent-meta">
                  {item.provider} / {item.model}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* C & B Grid: Incident Investigation + Selected Incident Detail */}
      <div className="ai-incidents-layout">
        <section className="panel" aria-labelledby="ai-incidents-heading">
          <div className="panel-header">
            <div>
              <h2 id="ai-incidents-heading" className="panel-title">
                Correlated Security Incidents
              </h2>
              <p className="panel-subtitle">
                Deterministic grouping by source IP, attack category, and 30-minute windows
              </p>
            </div>
            <span className="panel-badge">
              <span>{incidents.length} incidents</span>
            </span>
          </div>

          {incidents.length === 0 ? (
            <div className="panel-empty">
              No correlated incidents yet. Run traffic replay to generate alerts first.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="soc-table is-compact">
                <thead>
                  <tr>
                    <th scope="col">Incident</th>
                    <th scope="col">Source IP</th>
                    <th scope="col">Category</th>
                    <th scope="col">Alerts</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((inc) => {
                    const isSelected = inc.id === selectedIncidentId;
                    return (
                      <tr
                        key={inc.id}
                        className={`ai-clickable-row${isSelected ? " is-selected" : ""}`}
                        onClick={() => void loadIncidentDetail(inc.id)}
                      >
                        <td>
                          <div className="ai-inc-title-cell">{inc.title}</div>
                          <div className="mono-cell ai-muted" style={{ fontSize: "0.72rem" }}>
                            Last seen {formatTs(inc.last_seen)}
                          </div>
                        </td>
                        <td className="mono-cell">{inc.src_ip}</td>
                        <td>
                          <span className="attack-badge">{inc.attack_category}</span>
                        </td>
                        <td className="mono-cell">{inc.alert_count}</td>
                        <td>
                          <span className={`severity-badge ${severityClass(inc.severity)}`}>
                            {inc.severity}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`policy-badge ${
                              inc.status === "investigated" ? "is-allowlist" : "is-monitor"
                            }`}
                          >
                            {inc.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="ai-incident-detail-heading">
          <div className="panel-header">
            <div>
              <h2 id="ai-incident-detail-heading" className="panel-title">
                Incident Investigation Report
              </h2>
              <p className="panel-subtitle">
                {incidentDetail
                  ? `${incidentDetail.incident.src_ip} · ${incidentDetail.incident.attack_category}`
                  : "Select a correlated incident to review telemetry and generate AI synthesis"}
              </p>
            </div>
            {incidentDetail && (
              <button
                type="button"
                className="manual-block-btn is-primary"
                disabled={investigating}
                onClick={() =>
                  void handleInvestigate(
                    incidentDetail.incident.id,
                    Boolean(incidentDetail.incident.report)
                  )
                }
              >
                {incidentDetail.incident.report ? (
                  <RefreshCw size={13} />
                ) : (
                  <Sparkles size={13} />
                )}
                <span>
                  {investigating
                    ? "Investigating..."
                    : incidentDetail.incident.report
                      ? "Regenerate Report"
                      : "Investigate Incident"}
                </span>
              </button>
            )}
          </div>

          {incidentError && (
            <div className="table-error" role="alert">
              <AlertCircle size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              {incidentError}
            </div>
          )}

          {detailLoading ? (
            <div className="panel-empty">Loading deterministic incident evidence...</div>
          ) : !incidentDetail ? (
            <div className="panel-empty">Select an incident from the table.</div>
          ) : (
            <div className="ai-incident-detail-body">
              <div className="ai-meta-strip">
                <span>
                  Source IP: <strong className="mono-cell">{incidentDetail.incident.src_ip}</strong>
                </span>
                <span>
                  Alerts: <strong>{incidentDetail.incident.alert_count}</strong>
                </span>
                <span>
                  Sources:{" "}
                  <strong>{incidentDetail.incident.detection_sources.join(", ")}</strong>
                </span>
                {typeof incidentDetail.policy_context?.effective_precedence_summary ===
                  "string" && (
                  <span>
                    Active Policy:{" "}
                    <strong>
                      {incidentDetail.policy_context.effective_precedence_summary}
                    </strong>
                  </span>
                )}
              </div>

              {!incidentDetail.incident.report ? (
                <div className="ai-empty-report">
                  <p>
                    Deterministic correlation grouped{" "}
                    <strong>{incidentDetail.incident.alert_count}</strong> alert(s) between{" "}
                    <span className="mono-cell">
                      {formatTs(incidentDetail.incident.first_seen)}
                    </span>{" "}
                    and{" "}
                    <span className="mono-cell">
                      {formatTs(incidentDetail.incident.last_seen)}
                    </span>
                    . Click <strong>Investigate Incident</strong> to generate a grounded AI
                    report without altering any Traffic Controls policy.
                  </p>
                </div>
              ) : (
                <div className="ai-report-stack">
                  <div className="ai-section-block">
                    <h3>{incidentDetail.incident.report.incident_title}</h3>
                    <p>{incidentDetail.incident.report.summary}</p>
                  </div>

                  <div className="ai-two-col">
                    <div className="ai-section-block is-facts">
                      <h3>Supporting Evidence</h3>
                      <ul className="ai-bullet-list">
                        {incidentDetail.incident.report.supporting_evidence.map((e, i) => (
                          <li key={i}>{e}</li>
                        ))}
                      </ul>
                    </div>

                    <div className="ai-section-block">
                      <h3>Observed Timeline</h3>
                      <ul className="ai-bullet-list">
                        {incidentDetail.incident.report.timeline.map((t, i) => (
                          <li key={i}>{t}</li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  <div className="ai-section-block">
                    <h3>Risk Assessment ({incidentDetail.incident.report.suspected_attack_category})</h3>
                    <p>{incidentDetail.incident.report.risk_assessment}</p>
                  </div>

                  <div className="ai-two-col">
                    <div className="ai-section-block is-actions">
                      <h3>Recommended Investigation Steps (Advisory)</h3>
                      <ul className="ai-bullet-list">
                        {incidentDetail.incident.report.recommended_steps.map((s, i) => (
                          <li key={i}>{s}</li>
                        ))}
                      </ul>
                    </div>

                    <div className="ai-section-block is-limitations">
                      <h3>Uncertainties &amp; Limitations</h3>
                      <ul className="ai-bullet-list">
                        {incidentDetail.incident.report.uncertainties_and_limitations.map(
                          (u, i) => (
                            <li key={i}>{u}</li>
                          )
                        )}
                      </ul>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* D. AI Security Chat */}
      <section className="panel" aria-labelledby="ai-chat-heading">
        <div className="panel-header">
          <div>
            <h2 id="ai-chat-heading" className="panel-title">
              AI Security Chat
            </h2>
            <p className="panel-subtitle">
              Ask questions grounded in controlled read-only SQLite telemetry &amp; policy state
            </p>
          </div>
          <span className="panel-badge">
            <MessageSquare size={13} />
            <span>Facts vs. AI Interpretation</span>
          </span>
        </div>

        <div className="ai-chat-suggestions">
          {SUGGESTED_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              className="ai-suggestion-chip"
              disabled={chatLoading}
              onClick={() => void submitQuestion(q)}
            >
              {q}
            </button>
          ))}
        </div>

        <div className="ai-chat-thread" aria-live="polite">
          {chatMessages.length === 0 ? (
            <div className="panel-empty">
              Ask a question below or pick a prompt above to query ThreatLens evidence.
            </div>
          ) : (
            chatMessages.map((msg) => (
              <div
                key={msg.id}
                className={`ai-chat-bubble ${msg.role === "user" ? "is-user" : "is-assistant"}`}
              >
                <div className="ai-chat-bubble-head">
                  <strong>{msg.role === "user" ? "SOC Analyst" : "ThreatLens AI"}</strong>
                  <span className="mono-cell ai-muted">{formatTs(msg.timestamp)}</span>
                </div>
                <p className="ai-chat-answer">{msg.content}</p>

                {msg.payload && (
                  <div className="ai-chat-breakdown">
                    {msg.payload.observed_facts.length > 0 && (
                      <div className="ai-section-block is-facts">
                        <h3>Observed Database Facts</h3>
                        <ul className="ai-bullet-list">
                          {msg.payload.observed_facts.map((fact, idx) => (
                            <li key={idx}>{fact}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {msg.payload.interpretations.length > 0 && (
                      <div className="ai-section-block">
                        <h3>AI Interpretations</h3>
                        <ul className="ai-bullet-list">
                          {msg.payload.interpretations.map((interp, idx) => (
                            <li key={idx}>{interp}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {msg.payload.data_gaps.length > 0 && (
                      <div className="ai-section-block is-limitations">
                        <h3>Data Gaps &amp; Uncertainty</h3>
                        <ul className="ai-bullet-list">
                          {msg.payload.data_gaps.map((gap, idx) => (
                            <li key={idx}>{gap}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))
          )}
          {chatLoading && (
            <div className="ai-chat-loading">
              Retrieving bounded SQLite context and querying {aiStatus?.provider || "AI"}...
            </div>
          )}
        </div>

        {chatError && (
          <div className="table-error" role="alert" style={{ marginTop: 10 }}>
            {chatError}
          </div>
        )}

        <form className="ai-chat-form" onSubmit={handleChatFormSubmit}>
          <input
            type="text"
            className="manual-block-input is-reason"
            value={chatInput}
            onChange={(e) => setChatInput(e.target.value)}
            placeholder="Ask about blocked IPs, allowlist overrides, DoS alerts, or Autoencoder anomalies..."
            disabled={chatLoading}
          />
          <button
            type="submit"
            className="manual-block-btn is-primary"
            disabled={chatLoading || !chatInput.trim()}
          >
            <Send size={14} />
            <span>{chatLoading ? "Sending..." : "Ask AI"}</span>
          </button>
        </form>
      </section>
    </div>
  );
}
