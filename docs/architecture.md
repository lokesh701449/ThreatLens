# ThreatLens Architecture

ThreatLens combines three decoupled subsystems inside a FastAPI + SQLite (WAL mode) + React SOC architecture:

1. **Detection Intelligence:** Supervised Random Forest + unsupervised PyTorch Autoencoder.
2. **Traffic Controls:** Administrator Manual Block, Allowlist, and Monitor-only policy precedence.
3. **AI Security Analyst:** Advisory alert explanations, deterministic incident correlation/investigation, and controlled read-only security chat.

## End-to-End Request, Policy, Detection & AI Flow

```mermaid
flowchart TD
    Sim["Traffic Simulator (simulator/replay.py) or API Client"] -->|"POST /predict (src_ip, dst_ip, 41 NSL-KDD features)"| Ing["FastAPI Ingestion (backend/main.py)"]
    Ing --> Val["Pydantic Schema Validation (FlowFeatures + IP check)"]
    Val -->|"Invalid payload"| Err422["HTTP 422 Validation Error"]
    Val --> PolState["Load Active IP Policy State (backend/db.py: get_effective_ip_policy_state)"]

    PolState --> PrePol{"Pre-Inference Precedence (check_pre_inference_policy)"}
    PrePol -->|"1. Active Manual Block (overrides Allowlist)"| DropManual["Action: dropped_blocked_ip (Manual Block)"]
    PrePol -->|"3. Active Auto ML Block (no Allowlist)"| DropAuto["Action: dropped_blocked_ip (Auto Block)"]
    PrePol -->|"2. Allowlist OR 4. Default (+ Monitor-only flag)"| Prep["Build 41-Column DataFrame (ml.schema.FEATURES)"]

    Prep --> RF["Primary Classifier: Random Forest (ml/artifacts/model.joblib)"]
    Prep --> AE["Secondary Detector: Deep Autoencoder (ml/artifacts/autoencoder.pt + preprocessor)"]

    RF -->|"predicted_class + confidence"| PolRF["RF Confidence Policy (BLOCK >= 0.95, FLAG >= 0.70)"]
    AE -->|"MSE vs p97.5 (0.210598), fail-open if unavailable"| Hyb["Unified Hybrid Engine (backend/hybrid.py: evaluate_hybrid)"]
    PolRF --> Hyb
    PolState -->|"Allowlist override + Monitor-only tag"| Hyb

    Hyb -->|"2. Active Allowlist"| AllowOverride["Action: allowed (overrides ML block/flag, no alert)"]
    Hyb -->|"RF Normal + AE Normal"| Allow["Action: allowed (Normal, no alert)"]
    Hyb -->|"RF Normal + AE Anomalous"| FlagAE["Action: flagged (Suspicious Anomaly, medium severity, never auto-blocks)"]
    Hyb -->|"RF Attack + any AE (conf < 0.70)"| LogOnly["Action: logged (Attack detected, no alert)"]
    Hyb -->|"RF Attack + any AE (0.70 <= conf < 0.95)"| FlagRF["Action: flagged (Alert created, source = Random Forest or Both)"]
    Hyb -->|"RF Attack + any AE (conf >= 0.95)"| BlockRF["Action: blocked (Alert + 15-min simulated block in SQLite)"]

    DropManual --> DB[("SQLite (data/netguard.db, WAL Mode: flows, alerts, blocklist, ip_policies, policy_audit, ai_incidents, ai_investigations)")]
    DropAuto --> DB
    AllowOverride --> DB
    Allow --> DB
    FlagAE --> DB
    LogOnly --> DB
    FlagRF --> DB
    BlockRF --> DB

    DB -->|"2s Polling: /health, /hybrid-status, /stats, /alerts, /blocklist, /traffic-controls, /ai/status, /ai/incidents"| Proxy["Vite Dev Proxy (/api -> 127.0.0.1:8000)"]
    Proxy --> UI["React SOC Dashboard (Overview, Traffic Monitor, Traffic Controls, Alerts, AI Security Analyst, Analysis, Blocklist, Settings)"]

    UI -->|"POST/DELETE /traffic-controls & /blocklist (Human Admin Only)"| Ing
    UI -->|"POST /ai/explain-alert, /ai/investigate, /ai/chat (Advisory Only)"| AI["AI Security Analyst (backend/ai/* + External LLM via .env)"]
    DB -->|"Bounded, Sanitized Read-Only Evidence (No Raw SQL)"| AI
    AI -->|"Validated Pydantic JSON Report Cache (Never Writes Policy Tables)"| DB
```

## Key Architectural Decisions (Interview Summary)

1. **Centralized Policy Precedence (`backend/hybrid.py` & `backend/db.py`)**
   - Every incoming flow and Traffic Controls lookup follows one strict hierarchy:
     `1. Manual Block > 2. Explicit Allowlist > 3. Automatic ML Decision > 4. Default Processing`, with **Monitor-only** operating orthogonally as a non-blocking observation flag.
   - Manual blocks (`blocked_by="admin"`) and automatic ML blocks share the `blocklist` table (supporting both `minutes > 0` TTLs and `expires_at = NULL` permanent blocks), while `ip_policies` holds `allowlist` and `monitor` entries and `policy_audit` logs every administrator change.
   - Attempting to add an `allowlist` while an active manual block exists raises `HTTP 409 Conflict` unless explicitly confirmed (`force=true`), ensuring manual containment is never silently weakened.

2. **Primary Classifier + Secondary Unsupervised Anomaly Detector**
   - **Random Forest (`ml/artifacts/model.joblib`)** remains the primary 5-class classifier (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) and owns automatic blocking via `BLOCK_THRESHOLD = 0.95` and `FLAG_THRESHOLD = 0.70`.
   - **Deep Autoencoder (`ml/artifacts/autoencoder.pt`)** is trained solely on `Normal` traffic to flag out-of-distribution flows (`MSE > 0.210598`, frozen `p97.5`) as `Suspicious Anomaly` (`medium` severity) without ever triggering automatic blocks.

3. **Advisory AI Security Analyst & Security Boundaries (`backend/ai/`)**
   - Configured via `.env` (`.env.example`: `AI_PROVIDER`, `AI_API_KEY`, `AI_MODEL`, `AI_BASE_URL`, `AI_TIMEOUT`, `AI_MAX_RETRIES`) and invoked via `httpx` with bounded retries and strict Pydantic output schemas (`AlertExplanationReport`, `IncidentInvestigationReport`, `ChatAssistantReport`).
   - Network strings and policy reasons are treated as untrusted data inside an isolated `EVIDENCE_JSON` envelope (`prompts.py` + `sanitize_untrusted_text()`), SQLite queries remain parameterized read-only functions in `context_builder.py` (never LLM-generated SQL), completed reports cache in `ai_investigations`, and the AI layer has **zero write paths** to `blocklist`, `ip_policies`, `policy_audit`, or detection thresholds.
