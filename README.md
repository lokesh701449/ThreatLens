# ThreatLens — Hybrid ML NIDS, Traffic Controls & AI Security Analyst

ThreatLens is an AI-assisted Network Intrusion Detection and Operations platform combining:

1. **Detection Intelligence:** Supervised **Random Forest** 5-class classifier + unsupervised **PyTorch Deep Autoencoder** anomaly detector.
2. **Traffic Management:** Centralized **Traffic Controls** module with **Manual Block** (temporary or permanent), **Explicit Allowlist**, **Monitor-only** tracking, policy conflict detection, and SQLite audit history.
3. **AI Security Intelligence:** **AI Security Analyst** providing grounded **Alert Explanations**, deterministic **Incident Correlation & Investigation Reports**, and a controlled read-only **Security Chat**.

> **Scope & Honesty Notice:** ThreatLens is an interactive portfolio and research SOC platform, **not a production inline IPS or host firewall**. Traffic comes from replaying **NSL-KDD** dataset records (`simulator/replay.py`), **Autoencoder anomalies are statistical deviation signals rather than confirmed attacks**, IP enforcement is **simulated in SQLite** (`data/netguard.db`), and **AI outputs are strictly advisory** and cannot modify policies or firewall rules.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Key Features](#2-key-features)
3. [Technology Stack](#3-technology-stack)
4. [System Architecture Overview](#4-system-architecture-overview)
5. [Hybrid ML Detection Approach](#5-hybrid-ml-detection-approach)
6. [Traffic Controls & Policy Precedence](#6-traffic-controls--policy-precedence)
7. [AI Security Analyst Layer](#7-ai-security-analyst-layer)
8. [Dataset Information (NSL-KDD)](#8-dataset-information-nsl-kdd)
9. [Model Evaluation & Experimental Results](#9-model-evaluation--experimental-results)
10. [Backend API Endpoints](#10-backend-api-endpoints)
11. [Database Design](#11-database-design)
12. [Dashboard Views & Screenshots](#12-dashboard-views--screenshots)
13. [Installation & Setup (macOS)](#13-installation--setup-macos)
14. [Running the System & Traffic Simulator](#14-running-the-system--traffic-simulator)
15. [Testing & Verification](#15-testing--verification)
16. [Project Limitations & Future Improvements](#16-project-limitations--future-improvements)

---

## 1. Problem Statement

Signature-based rules struggle on novel attack variations, whereas unsupervised anomaly detectors alone generate too many false positives for safe autonomous blocking. Meanwhile, security operators also need deterministic manual overrides (to block suspicious hosts preemptively, allowlist trusted scanners, or observe hosts without blocking) alongside plain-language explanations of why alerts fired. ThreatLens unifies dual-model ML detection, explicit administrator policy precedence, and grounded LLM investigation workflows in a transparent full-stack SOC application.

---

## 2. Key Features

- **Hybrid Dual-Model Inference:** Evaluates an independent 5-class scikit-learn Random Forest (`ml/artifacts/model.joblib`) alongside a Normal-trained PyTorch Deep Autoencoder (`ml/artifacts/autoencoder.pt`) on unblocked connections.
- **Conservative ML Safety Guardrails:** Random Forest retains sole authority over automatic blocking (`confidence >= 0.95`). Autoencoder anomalies can flag unusual traffic (`medium` severity) for review, but **never** automatically block an IP.
- **Traffic Controls Module:** Full manual IP lifecycle management supporting **Block** (temporary minutes or permanent), **Allowlist** (overrides automatic ML blocking), and **Monitor-only** observation with conflict warnings (`HTTP 409`) and `policy_audit` logging.
- **AI Security Analyst (`backend/ai/`):** Configurable OpenAI-compatible LLM integration (configured for Groq via `.env`) offering cached alert explanations (`Explain with AI`), deterministic incident clustering (`GET /ai/incidents`), AI investigation reports (`POST /ai/investigate/{incident_id}`), and controlled natural-language security chat (`POST /ai/chat`).
- **Prompt-Injection & Grounding Safeguards:** Separates system instructions from untrusted `EVIDENCE_JSON` strings, enforces bounded read-only SQLite context (zero LLM-generated SQL), validates outputs with Pydantic, and cleanly separates observed database facts from AI interpretations.
- **Dark SOC Dashboard:** React + TypeScript + Recharts UI polling every 2 seconds across **Overview**, **Traffic Monitor**, **Traffic Controls**, **Alerts**, **AI Security Analyst**, **Analysis**, **Blocklist**, and **Settings**.

---

## 3. Technology Stack

| Layer | Technologies |
|---|---|
| **Supervised ML** | Python `3.10+`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `matplotlib` |
| **Unsupervised ML** | `PyTorch` (`torch`, CPU inference) |
| **AI Security Layer** | `httpx` (OpenAI-compatible REST API / Groq), `python-dotenv`, `Pydantic` |
| **Backend API** | `FastAPI`, `Uvicorn`, `Pydantic` |
| **Database** | SQLite via Python standard library `sqlite3` (WAL mode) |
| **Simulator** | Python `requests` (`Session`), `argparse`, `ml.schema` |
| **SOC Dashboard** | `React 19`, `TypeScript`, `Vite 6`, `Recharts 3`, `Lucide React`, custom CSS |
| **Testing** | `pytest`, `httpx` (`TestClient` / `MockTransport`), `tsc --noEmit` |

---

## 4. System Architecture Overview

Incoming flow payloads pass through centralized policy precedence before ML inference (`backend/main.py` + `backend/hybrid.py`):

1. **Pre-Inference Policy Check (`check_pre_inference_policy()`):** Checks `blocklist` and `ip_policies` in SQLite. Active **Manual Blocks** drop traffic immediately (`dropped_blocked_ip`), even if an allowlist exists. Active **Allowlists** bypass stale automatic blocks so traffic proceeds to inspection. Active **Automatic Blocks** drop traffic until TTL expiry or manual unblock.
2. **Primary Classification:** Random Forest predicts `Normal`, `DoS`, `Probe`, `R2L`, or `U2R` with confidence score.
3. **Secondary Anomaly Detection:** Autoencoder (`ml/artifacts/autoencoder.pt` + `autoencoder_preprocessor.pkl`) computes MSE reconstruction error against `p97.5` (`0.210598`), failing open to RF-only if unavailable.
4. **Unified Hybrid Decision (`evaluate_hybrid()`):** Applies Allowlist overrides if active, otherwise merges RF policy (`backend/policy.py`), AE anomaly flag, and `[Monitor-only active]` metadata.
5. **SQLite Persistence & AI Layer:** Telemetry writes to `data/netguard.db`. On explicit analyst request, `backend/ai/` reads bounded SQLite evidence and persists cached reports in `ai_incidents` and `ai_investigations` without altering operational policy tables.

See [docs/architecture.md](docs/architecture.md) for the complete Mermaid flowchart and architectural notes.

---

## 5. Hybrid ML Detection Approach

### 5.1 Random Forest — Primary Classifier (`ml/train.py`)
- **Pipeline:** `ColumnTransformer` (`OneHotEncoder(handle_unknown="ignore")` on `protocol_type`, `service`, `flag`; passthrough on 38 numeric features) + `RandomForestClassifier(n_estimators=150, class_weight="balanced", random_state=42)`.
- **Policy (`backend/policy.py`):**
  - `Normal` -> `allowed` (no alert)
  - Attack with `confidence >= 0.95` (`BLOCK_THRESHOLD`) -> `blocked` (alert + 15-minute simulated auto-block)
  - Attack with `0.70 <= confidence < 0.95` (`FLAG_THRESHOLD`) -> `flagged` (alert, no block)
  - Attack with `confidence < 0.70` -> `logged` (stored, no alert)
  - Severities: `U2R = critical`, `DoS = high`, `R2L = high`, `Probe = medium`.

### 5.2 Deep Autoencoder — Secondary Anomaly Detector (`ml/autoencoder.py`, `ml/train_autoencoder.py`)
- **Architecture:** Symmetric CPU MLP (`76 -> 64 -> 32 -> 12 -> 32 -> 64 -> 76`, `ReLU`, `Dropout(0.1)` in encoder), trained with `MSELoss` and `Adam(lr=0.001, weight_decay=1e-5)`.
- **Preprocessing:** Fitted exclusively on Normal training records (`48,486` rows): dense `OneHotEncoder(handle_unknown="ignore")` on 3 categoricals, `log1p` + `StandardScaler` on 16 heavy-tailed numeric columns, and `StandardScaler` on 22 remaining numeric columns.
- **Thresholds (frozen before validation on `6,061` held-out Normal calibration rows):**
  - `p95`: `0.119902` (~4.8% IID Normal FPR)
  - **`p97.5` (production default): `0.210598`** (~2.5% IID Normal FPR)
  - `p99`: `0.422883` (~1.1% IID Normal FPR)

### 5.3 Hybrid Decision Matrix (`backend/hybrid.py`)

| Random Forest | Autoencoder (`MSE > 0.210598`) | `detection_status` | `detection_source` | Action & Severity |
|---|---|---|---|---|
| `Normal` | `Normal` | `Normal` | `none` | `allowed` (no alert) |
| `Normal` | `Anomalous` | `Suspicious anomaly — flag for investigation` | `Autoencoder` | `flagged`, `severity="medium"` (**never auto-blocks**) |
| `Attack` | `Normal` | `Attack detected by classifier` | `Random Forest` | Preserves `decide()` (`logged`/`flagged`/`blocked`), RF severity |
| `Attack` | `Anomalous` | `Attack detected with additional anomaly evidence` | `Both` | Preserves `decide()` (never upgrades `flagged` to `blocked`), RF severity |

---

## 6. Traffic Controls & Policy Precedence

Managed in **Traffic Controls** (`dashboard/src/components/TrafficControls.tsx`) and enforced centrally in `backend/hybrid.py` + `backend/db.py`:

| Priority | Policy | Storage | Behavior |
|---:|---|---|---|
| **1** | **Explicit Manual Block** | `blocklist` (`blocked_by='admin'`) | Drops traffic pre-inference (`dropped_blocked_ip`). Supports temporary (`minutes > 0`) or permanent (`expires_at = NULL`). Always wins over Allowlist; attempting to add an allowlist without `force=true` returns `HTTP 409 Conflict`. |
| **2** | **Explicit Allowlist** | `ip_policies` (`policy_type='allowlist'`) | Overrides automatic ML blocks/flags (`action="allowed"`, `create_alert=False`, `detection_source="Allowlist"`) while still recording flow telemetry. |
| **3** | **Automatic ML Decision** | `blocklist` (`blocked_by='auto'`) + ML | Drops on active auto-block; otherwise runs RF + Autoencoder evaluation. |
| **4** | **Default Processing** | — | Normal traffic allowed and logged. |
| **Flag** | **Monitor-only** | `ip_policies` (`policy_type='monitor'`) | Non-blocking observation flag; appends `[Monitor-only active]` to `detection_reason` and aggregates per-IP flow counts in `monitored_stats`. |

Every manual create, update, conflict override, and removal writes an immutable record to `policy_audit`. Expired entries are automatically deactivated (`_deactivate_expired_rows()`).

---

## 7. AI Security Analyst Layer

Located in `backend/ai/` and rendered inside **Alerts** (**Explain with AI** modal) and the **AI Security Analyst** tab:

- **Alert Explanation (`POST /ai/explain-alert/{alert_id}`):** Retrieves the alert, associated flow (handles missing flow gracefully), active Traffic Controls precedence summary, and up to 8 related alerts. Validates LLM output against `AlertExplanationReport` (`summary`, `attack_explanation`, `detection_reason`, `evidence`, `risk_assessment`, `recommended_actions`, `limitations`, `confidence_note`) and caches in `ai_investigations` (`?refresh=true` regenerates).
- **Deterministic Incident Correlation & Investigation (`GET /ai/incidents`, `POST /ai/investigate/{incident_id}`):** deterministically groups alerts by `(src_ip, attack_category)` split across >30-minute gaps (`CORRELATION_GAP`), tracks status (`open` vs `investigated`), and synthesizes grounded `IncidentInvestigationReport` summaries with timeline and advisory steps.
- **Controlled Security Chat (`POST /ai/chat`):** Extracts valid IPv4/IPv6 tokens and keywords safely in `context_builder.py`, fetches bounded read-only SQLite slices (`stats`, `hybrid_status`, `traffic_controls`, latest alerts, recent audit logs, mentioned-IP deep dives), and enforces `ChatResponse` separation between `observed_facts`, `interpretations`, `referenced_entities`, and `data_gaps`.
- **Safety Boundaries:** `.env` secrets are gitignored and never sent to prompts, logs, or React; all untrusted text is stripped and length-bounded (`sanitize_untrusted_text()`); LLM responses cannot modify `blocklist`, `ip_policies`, thresholds, or OS settings.

---

## 8. Dataset Information (NSL-KDD)

Production ThreatLens uses NSL-KDD (`43` columns: `41` features + raw attack label + `difficulty`, with `difficulty` dropped):

| File | Rows | Role in Production |
|---|---:|---|
| `data/KDDTrain+.txt` | 125,973 | 90% train (`113,375`) / 10% stratified validation (`12,598`) for RF; Normal-only `80/10/10` within train split for Autoencoder |
| `data/KDDTest+.txt` | 22,544 | Final RF evaluation and simulator replay source (never used for training or threshold tuning) |

Attack labels map to 5 classes (`ml/schema.py`): `Normal`, `DoS`, `Probe`, `R2L`, and `U2R`.

---

## 9. Model Evaluation & Experimental Results

### 9.1 Production Random Forest (`ml/artifacts/metrics.json`)

| Evaluation Split | Rows | 5-Class Acc | Binary Acc | Binary Prec | Binary Rec | Binary F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Validation (10% `KDDTrain+`)** | 12,598 | 0.9994 | 0.9994 | 0.9993 | 0.9993 | 0.9993 | 0.0006 |
| **Test (`KDDTest+`)** | 22,544 | 0.7457 | 0.7578 | 0.9662 | 0.5953 | 0.7367 | 0.0275 |

**`KDDTest+` Per-Class Recall (Random Forest):** `Normal = 97.25%` (`9,711`), `DoS = 77.29%` (`7,460`), `Probe = 61.63%` (`2,421`), `R2L = 3.50%` (`2,885`), `U2R = 10.45%` (`67`).

### 9.2 Production Autoencoder (`iid_stratified` Validation Track, Binary Anomaly Detection)

*Note: The Autoencoder outputs a scalar reconstruction error (`Normal` vs `Anomaly`), not a 5-class label.*

| Threshold | Acc | Prec | Recall | F1 | Val FPR | ROC-AUC / PR-AUC |
|---|---:|---:|---:|---:|---:|---|
| `p95` (`0.119902`) | 0.9386 | 0.9434 | 0.9236 | 0.9334 | 0.0483 | `0.9836` / `0.9642` |
| **`p97.5` (`0.210598`, active)** | **0.9100** | **0.9666** | **0.8354** | **0.8962** | **0.0251** | `0.9836` / `0.9642` |
| `p99` (`0.422883`) | 0.8942 | 0.9848 | 0.7848 | 0.8735 | 0.0105 | `0.9836` / `0.9642` |

### 9.3 Isolated Research Experiments (`experiments/`, Non-Production)

Additional isolated research benchmarks remain local under `experiments/` (untracked in Git and **not integrated** into production ThreatLens):
- **NSL-KDD Unseen-Subtype Holdouts:** Evaluated Autoencoder vs. Regularized RF & ExtraTrees (`subtype_option_a` Autoencoder F1 `0.8190` vs. `warezclient` blind spot in `subtype_option_b`).
- **NF-UNSW-NB15-v2 Benchmarks:** Evaluated RF, ExtraTrees, and a PyTorch MLP on NetFlow v2 (`Config B` excluding IPs & TTLs).

---

## 10. Backend API Endpoints

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

### Detection, Telemetry & Blocklist
| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Returns `{"status": "ok", "model_loaded": bool}`. |
| `GET` | `/hybrid-status` | Returns RF/AE readiness, `ae_threshold`, and hybrid detection counts. |
| `POST` | `/predict` | Enforces Traffic Controls precedence (`1 > 2 > 3`), runs RF + AE, persists flow/alert/auto-block, and returns hybrid + policy reason metadata. |
| `GET` | `/alerts` | Returns newest alerts (`limit` `1–500`, optional `attack_type`) with MSE & detection source. |
| `GET` | `/stats` | Returns `total_flows`, `total_attacks`, `dropped_by_blocklist`, `active_blocks`, `attacks_by_type`, `flows_per_minute`, `top_source_ips`, `avg_latency_ms`. |
| `GET` | `/blocklist` | Returns active, non-expired simulated blocklist rows. |
| `POST` | `/blocklist` | Adds an IP block (`{ip, reason, minutes}`, `minutes: null` for permanent, validated IPv4/IPv6). |
| `DELETE` | `/blocklist/{ip}` | Unblocks an IP (`active = 0`) and records an audit entry. |
| `POST` | `/reset` | Clears `flows`, `alerts`, `blocklist`, `ip_policies`, `policy_audit`, `ai_incidents`, and `ai_investigations`. |

### Traffic Controls & AI Security Analyst
| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/traffic-controls` | Returns policy KPI summary, active policies with conflict flags, `monitored_stats`, `observed_ips`, and `audit_history`. |
| `POST` | `/traffic-controls` | Creates or updates a `block`, `allowlist`, or `monitor` policy (`force=true` required to record allowlist alongside active manual block; otherwise returns `409`). |
| `DELETE` | `/traffic-controls/{policy_type}/{ip}` | Deactivates an active policy (`block`, `allowlist`, or `monitor`) and logs removal to `policy_audit`. |
| `GET` | `/ai/status` | Returns safe non-secret AI configuration readiness and stored investigation overview (zero LLM calls). |
| `POST` | `/ai/explain-alert/{alert_id}` | Generates or returns cached (`?refresh=false`) Pydantic-validated AI explanation for an alert. |
| `GET` | `/ai/incidents` | Runs deterministic alert correlation and returns grouped incident summaries. |
| `GET` | `/ai/incidents/{incident_id}` | Returns correlated alert/flow evidence, IP policy context, and any saved AI report. |
| `POST` | `/ai/investigate/{incident_id}` | Generates or returns cached AI investigation report (`?refresh=false`) and marks incident `investigated`. |
| `POST` | `/ai/chat` | Answers natural-language SOC questions using bounded read-only SQLite slices (`observed_facts` vs. `interpretations`). |

---

## 11. Database Design

ThreatLens uses Python's `sqlite3` in **WAL mode** (`data/netguard.db`, configurable via `DB_PATH`) with UTC ISO-8601 timestamps and migration-safe schema setup in `backend/db.py`:

| Table | Key Columns | Purpose |
|---|---|---|
| `flows` | `ts`, `src_ip`, `dst_ip`, `protocol_type`, `service`, `label`, `confidence`, `action`, `latency_ms`, `anomaly_score`, `is_anomalous`, `detection_status`, `detection_source`, `detection_reason` | Per-flow classification, anomaly score, and drop/allow/flag action history |
| `alerts` | `flow_id`, `ts`, `src_ip`, `attack_type`, `confidence`, `severity`, `status`, hybrid columns | Generated alerts (RF attacks >= `0.70` and unconfirmed Autoencoder anomalies) |
| `blocklist` | `ip`, `reason`, `blocked_at`, `expires_at` (`NULL` = permanent), `blocked_by`, `active` | Shared source of truth for automatic and manual IP blocks |
| `ip_policies` | `ip`, `policy_type` (`allowlist` \| `monitor`), `reason`, `created_at`, `expires_at`, `created_by`, `active` | Administrator allowlist and monitor-only host rules |
| `policy_audit` | `ip`, `action_type`, `reason`, `created_at`, `expires_at`, `active`, `source` | Audit log for manual policy creates, edits, removals, and unblocks |
| `ai_incidents` | `id`, `correlation_key`, `title`, `src_ip`, `attack_category`, `severity`, `detection_sources`, `alert_ids`, `alert_count`, `first_seen`, `last_seen`, `status`, `updated_at` | Deterministic correlated incident clusters |
| `ai_investigations` | `id`, `target_type`, `target_id`, `report_json`, `provider`, `model`, `status`, `created_at`, `updated_at` | Cached JSON reports for alert explanations and incident investigations |

---

## 12. Dashboard Views & Screenshots

Capture screenshots from your running SOC dashboard (`http://localhost:5173`):
- `docs/screenshots/overview.png` — *Overview: KPI cards, Traffic Overview chart, Attack Distribution donut, Recent Alerts, System Status.*
- `docs/screenshots/traffic-controls.png` — *Traffic Controls: Manual Block, Allowlist, Monitor-only controls, active policy table, and audit log.*
- `docs/screenshots/ai-analyst.png` — *AI Security Analyst: AI Overview, Correlated Incidents, Investigation Report, and Facts-vs-Interpretation Chat.*

---

## 13. Installation & Setup (macOS)

**Prerequisites:** macOS with Python `3.10+` and Node.js (`18+`) with `npm`.

1. **Clone the repository:**
   ```bash
   git clone https://github.com/lokesh701449/ThreatLens.git
   cd ThreatLens
   ```

2. **Create a virtual environment and install Python dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Install React dashboard dependencies:**
   ```bash
   cd dashboard
   npm install
   cd ..
   ```

4. **Configure AI environment variables (for AI Security Analyst features):**
   Copy `.env.example` to `.env` (never commit `.env`) and set your API key:
   ```bash
   cp .env.example .env
   ```
   ```env
   AI_PROVIDER=groq
   AI_API_KEY=your_api_key_here
   AI_MODEL=openai/gpt-oss-120b
   AI_BASE_URL=https://api.groq.com/openai/v1
   AI_TIMEOUT=45
   AI_MAX_RETRIES=2
   ```

5. **Download NSL-KDD datasets into `data/`:**
   ```bash
   mkdir -p data
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt" -o data/KDDTrain+.txt
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt" -o data/KDDTest+.txt
   ```

6. **Train models (if `ml/artifacts/` files are missing):**
   ```bash
   source .venv/bin/activate
   python -m ml.train
   python -m ml.train_autoencoder
   ```

### Environment Variables Reference

| Variable | Default | Purpose |
|---|---|---|
| `DB_PATH` | `data/netguard.db` | SQLite database path |
| `MODEL_PATH` | `ml/artifacts/model.joblib` | Random Forest artifact path |
| `AE_MODEL_PATH` | `ml/artifacts/autoencoder.pt` | Autoencoder weights path |
| `AE_PREPROCESSOR_PATH` | `ml/artifacts/autoencoder_preprocessor.pkl` | Autoencoder preprocessor path |
| `AE_META_PATH` | `ml/artifacts/autoencoder_meta.json` | Autoencoder metadata/threshold path |
| `AE_THRESHOLD` | `0.210598` (from metadata) | Optional MSE threshold override |
| `BLOCK_THRESHOLD` | `0.95` | RF confidence threshold for auto-block |
| `FLAG_THRESHOLD` | `0.70` | RF confidence threshold for flagging |
| `BLOCK_MINUTES` | `15` | Default auto-block TTL in minutes |
| `API_URL` | `http://127.0.0.1:8000` | Target backend URL for simulator |
| `AI_PROVIDER` | `groq` | Configured LLM provider (`groq` / OpenAI-compatible) |
| `AI_API_KEY` | *(required in `.env`)* | Provider API secret (`GROQ_API_KEY` alias supported) |
| `AI_MODEL` | `openai/gpt-oss-120b` | Chat completion model ID |
| `AI_BASE_URL` | `https://api.groq.com/openai/v1` | OpenAI-compatible chat completions base URL |
| `AI_TIMEOUT` | `45` | Request timeout in seconds (clamped `5–120`) |
| `AI_MAX_RETRIES` | `2` | Bounded retry count on transient 429/5xx/network errors (`0–3`) |

---

## 14. Running the System & Traffic Simulator

Open three terminals from the project root:

**Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`):**
```bash
.venv/bin/uvicorn backend.main:app --reload --port 8000
```

**Terminal 2 — React SOC Dashboard (`http://localhost:5173`):**
```bash
cd dashboard && npm run dev
```

**Terminal 3 — Traffic Replay Simulator:**
```bash
.venv/bin/python -m simulator.replay --scenario demo
```

Simulator flags (`simulator/replay.py`): `--file`, `--scenario` (`demo` | `normal-only` | `attack-only` | `mixed`), `--rate`, `--limit`. Normal replay traffic uses `10.0.0.2–10.0.0.60`; attack replay traffic uses `203.0.113.10–203.0.113.14`; destination IP is `10.0.1.10`. Ground-truth labels are never sent to `/predict`.

---

## 15. Testing & Verification

```bash
# Python unit, policy, API, hybrid, Traffic Controls, and mocked AI suite (uses temporary DBs)
.venv/bin/pytest -q

# Frontend TypeScript check and Vite production build
cd dashboard && npx tsc --noEmit && npm run build
```

Test coverage (`47` tests total):
- `tests/test_policy.py` (`17` tests): threshold boundaries (`0.95`, `0.949`, `0.70`, `0.699`), severities, validation errors.
- `tests/test_api.py` (`8` tests): `/health`, `/predict`, `/alerts`, `/stats`, `/blocklist`, expiry, unblock, `/reset`.
- `tests/test_hybrid.py` (`9` tests): all 4 hybrid matrix outcomes, non-blocking AE invariant, missing/failing AE fallback, RF error handling, SQLite schema migration.
- `tests/test_traffic_controls.py` (`6` tests): manual block on normal/suspicious IPs, permanent blocks, allowlist overriding ML blocks, manual block > allowlist precedence & HTTP `409` conflicts, monitor-only observation, TTL expiry, invalid IP rejection.
- `tests/test_ai_analyst.py` (`7` tests, mocked HTTP/LLM): alert explanation + SQLite caching, `404` invalid alert, missing associated flow handling, provider outage + non-blocking fallback, `429` rate limit, malformed JSON & Pydantic failure (`502`), incident correlation + investigation report, controlled DB chat retrieval + policy immutability.

---

## 16. Project Limitations & Future Improvements

### Current Limitations
- **Replay-Based Telemetry Only:** `simulator/replay.py` replays NSL-KDD rows rather than capturing live NIC packets or NetFlow streams.
- **Simulated Enforcement Only:** Blocklist, Allowlist, and Monitor-only policies apply in SQLite only and do not configure `pf`, `iptables`, or host firewall rules.
- **Advisory AI Outputs & Quota Dependence:** AI explanations and chat depend on external LLM availability/quotas (failing safely with HTTP `503`/`429` while core ML detection keeps working) and never validate ground truth beyond stored SQLite evidence.
- **Autoencoder & NSL-KDD Trade-offs:** Unsupervised MSE anomaly flags (`~2.5%` Normal FPR at `p97.5`) indicate statistical deviation rather than confirmed attack classes; RF test recall on unseen `KDDTest+` `R2L` (`3.50%`) and `U2R` (`10.45%`) subtypes remains low.

### Future Improvements
- Live packet/flow capture adapter (e.g., Scapy or NetFlow v9/IPFIX collector) replacing static dataset replay.
- WebSocket `/ws/alerts` push telemetry alongside 2-second REST polling.
- Analyst alert-triage workflow (`new` -> `investigating` -> `resolved`) with human-approved containment actions wired directly to Traffic Controls APIs.
