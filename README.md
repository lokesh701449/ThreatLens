# ThreatLens — Hybrid ML NIDS, HITL Response, Controlled Firewall & AI Security Analyst

ThreatLens is an end-to-end Network Intrusion Detection and Security Operations (SOC) platform combining:

1. **Hybrid ML Detection:** Supervised **Random Forest** 5-class classifier (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) paired with an unsupervised **PyTorch Deep Autoencoder** anomaly detector.
2. **Human-in-the-Loop (HITL) Approvals & Notifications:** High-confidence ML `BLOCK` proposals enqueue deduplicated `PENDING` approval requests rather than blocking blindly; authenticated analysts and admins select temporary or permanent durations with immutable SQLite audit trails and real-time in-app notifications.
3. **Controlled Firewall Adapter & Monitoring:** Abstract `FirewallAdapter` architecture (`DryRunFirewallAdapter` for development, `MockFirewallAdapter` for tests) decoupling SQLite application policy state from simulated enforcement, complete with protected-IP safeguards, rollback handling, expiry sync, and a dedicated **Firewall Monitor** dashboard.
4. **Authentication & RBAC:** Argon2id password hashing, HttpOnly session cookies, CSRF protection, login rate limiting, and backend-enforced `ADMIN` / `ANALYST` permissions.
5. **Traffic Controls & AI Security Analyst:** Pre-inference policy precedence (`Manual Block > Allowlist > Auto/ML Block`), grounded AI alert explanations, deterministic incident correlation (`ai_incidents`), and controlled read-only SOC security chat.
6. **Isolated Zeek & ML Research Modules:** Separate Zeek JSON ingestion (`zeek_v1`), causal 60-second host-window aggregation (`zeek/`), and offline IoT-23 / NF-UNSW-NB15-v2 generalization experiments (`experiments/`, `ml/zeek/`) completely isolated from production inference.

> **Scope & Safety Notice:** ThreatLens is an interactive portfolio and security research platform, **not a production inline IPS**. Production detection replays **NSL-KDD** records (`simulator/replay.py`) rather than live NIC packet capture; **Autoencoder anomalies are statistical deviation signals rather than confirmed attacks**; **OS firewall enforcement is strictly DISABLED** (`DryRunFirewallAdapter` only, zero shell/`pfctl` commands); **AI outputs are advisory only** and never mutate policies or firewall state.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Key Features](#2-key-features)
3. [Technology Stack](#3-technology-stack)
4. [System Architecture Overview](#4-system-architecture-overview)
5. [Hybrid ML Detection Approach](#5-hybrid-ml-detection-approach)
6. [HITL Approvals, Traffic Controls & Policy Precedence](#6-hitl-approvals-traffic-controls--policy-precedence)
7. [Controlled Firewall Enforcement & Monitoring](#7-controlled-firewall-enforcement--monitoring)
8. [Authentication, RBAC & Notifications](#8-authentication-rbac--notifications)
9. [AI Security Analyst Layer](#9-ai-security-analyst-layer)
10. [Dataset Information (NSL-KDD)](#10-dataset-information-nsl-kdd)
11. [Model Evaluation & Isolated Research Modules](#11-model-evaluation--isolated-research-modules)
12. [Backend API Endpoints](#12-backend-api-endpoints)
13. [Database Design](#13-database-design)
14. [Dashboard Views & Screenshots](#14-dashboard-views--screenshots)
15. [Installation & Setup (macOS)](#15-installation--setup-macos)
16. [Running the System & Traffic Simulator](#16-running-the-system--traffic-simulator)
17. [Testing & Verification](#17-testing--verification)
18. [Project Limitations & Future Improvements](#18-project-limitations--future-improvements)

---

## 1. Problem Statement

Signature and supervised NIDS models struggle on unseen attack subtypes, while unsupervised anomaly detectors produce too many false positives for autonomous blocking. Furthermore, real SOC teams require human-in-the-loop accountability, scoped enforcement windows, clear separation between application policy state and firewall actions, role-based access control, and evidence-grounded investigation summaries. ThreatLens integrates these controls in one auditable full-stack application.

---

## 2. Key Features

- **Hybrid Dual-Model Inference:** Runs scikit-learn Random Forest (`ml/artifacts/model.joblib`) and Normal-trained PyTorch Deep Autoencoder (`ml/artifacts/autoencoder.pt`) in `POST /predict`, failing open to RF-only if AE artifacts are unavailable.
- **Conservative Autonomous Safety Rules:** Random Forest classifies attacks; high-confidence `BLOCK` candidates (`>= 0.95`) create one deduplicated `PENDING` approval per `(source_ip, BLOCK)` instead of applying immediate blocks. Autoencoder-only anomalies (`MSE > 0.210598`) alert at `medium` severity and never trigger block proposals.
- **Human-in-the-Loop Response & Audit:** Supports idempotent `POST /approvals`, reviewer-selected durations (`5m`, `15m`, `30m`, `60m`, `360m`, `1440m`, plus `ADMIN`-only permanent blocks), expiry timestamps calculated from approval execution time, append-only SQLite audit triggers (`trg_approval_audit_no_update`, `trg_approval_audit_no_delete`), and in-app notifications.
- **Controlled Firewall Enforcement (`backend/firewall.py`):** Exposes `add_block`, `remove_block`, `get_status`, and `health_check` across `DryRunFirewallAdapter` (default) and `MockFirewallAdapter`, with protected-IP refusal (loopback, link-local, unspecified, multicast, host interfaces, gateway, and active operator IP), SQLite savepoint + compensating rollback, rule expiry cleanup, and explicit operator rollback (`POST /approvals/{id}/rollback`).
- **Authentication & RBAC (`backend/auth.py`):** Argon2id credentials, server-side SHA-256 session tokens in HttpOnly cookies, synchronizer CSRF headers (`X-CSRF-Token`), brute-force rate limiting, CLI admin bootstrap (`python -m backend.bootstrap_admin`), and `ADMIN` vs `ANALYST` permissions enforced on every API route.
- **Traffic Controls Module:** Manual administrative emergency overrides (`block`), `allowlist` overrides of ML rules, `monitor`-only tracking, HTTP `409` conflict guards, and `policy_audit` logging.
- **AI Security Analyst (`backend/ai/`):** OpenAI-compatible LLM integration (Groq default) providing cached alert explanations, deterministic incident correlation (`ai_incidents` synced via SQLite `alerts` triggers), incident reports, and fact-separated SOC chat with untrusted-input sanitization.
- **SOC React Dashboard (`dashboard/`):** Role-aware UI across **Overview**, **Traffic Monitor**, **Traffic Controls**, **Approvals**, **Firewall Monitor**, **Alerts**, **AI Security Analyst**, **Analysis**, **Blocklist**, **User Management** (`ADMIN`), and **Settings**.

---

## 3. Technology Stack

| Layer | Technologies |
|---|---|
| **Supervised ML** | Python `3.10+`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `matplotlib` |
| **Unsupervised ML** | `PyTorch` (`torch`, CPU inference) |
| **Authentication & Security** | `argon2-cffi` (Argon2id), SHA-256 session tokens, HttpOnly cookies, CSRF tokens |
| **AI Security Layer** | `httpx` (OpenAI-compatible REST / Groq), `python-dotenv`, `Pydantic` |
| **Backend API & Enforcement** | `FastAPI`, `Uvicorn`, `Pydantic`, custom `FirewallAdapter` abstraction |
| **Database** | SQLite via Python standard library `sqlite3` (WAL mode + triggers) |
| **Zeek & Offline Research** | Zeek JSON parser/normalizer/windowing (`zeek/`), IoT-23 & NF-UNSW-NB15-v2 experiments |
| **Simulator** | Authenticated `requests.Session` CLI (`simulator/replay.py`), `argparse` |
| **SOC Dashboard** | `React 19`, `TypeScript`, `Vite 6`, `Recharts 3`, `Lucide React`, custom CSS |
| **Testing** | `pytest` (`133` tests), `httpx`/`TestClient`, `tsc --noEmit`, `vite build` |

---

## 4. System Architecture Overview

Authenticated flow payloads enter `POST /predict` (`backend/main.py`):

1. **Pre-Inference Policy Precedence (`check_pre_inference_policy()`):** Checks `blocklist` and `ip_policies` in SQLite. Active **Manual Blocks** drop traffic immediately (`dropped_blocked_ip`). Active **Allowlists** bypass automatic blocks. Active approved/auto blocks drop traffic until expiration or unblock/rollback.
2. **Primary Random Forest Classification:** Predicts `Normal`, `DoS`, `Probe`, `R2L`, or `U2R` with class probability confidence.
3. **Secondary PyTorch Autoencoder:** Computes MSE reconstruction error against frozen `p97.5` (`0.210598`), failing open to RF-only on unavailability.
4. **Hybrid Decision (`evaluate_hybrid()`):** Applies Allowlist or Monitor-only flags without ever letting Autoencoder anomalies escalate to blocking.
5. **HITL Queuing vs. Enforcement:** Flows scoring `action="blocked"` create or reuse one `PENDING` `approval_requests` row (`create_or_get_ml_block_approval()`). Only **human-approved `BLOCK` requests** (or explicit `ADMIN` emergency overrides) write SQLite `blocklist` policy entries and invoke the controlled non-OS `FirewallAdapter` (`DryRunFirewallAdapter` by default).
6. **AI Security Analyst & Notifications:** Approval lifecycle events generate persistent `notifications`; explicit analyst actions query bounded read-only SQLite evidence for cached Pydantic-validated LLM reports.

See [docs/architecture.md](docs/architecture.md) for the Mermaid flowchart.

---

## 5. Hybrid ML Detection Approach

### 5.1 Random Forest — Primary Classifier (`ml/train.py`)
- **Pipeline:** `ColumnTransformer` (`OneHotEncoder(handle_unknown="ignore")` on `protocol_type`, `service`, `flag`; passthrough on 38 numeric features) + `RandomForestClassifier(n_estimators=150, class_weight="balanced", random_state=42)`.
- **Decision Policy (`backend/policy.py`):**
  - `Normal` -> `allowed` (no alert)
  - Attack with `confidence >= 0.95` (`BLOCK_THRESHOLD`) -> `blocked` (alert + `PENDING` ML HITL approval proposal)
  - Attack with `0.70 <= confidence < 0.95` (`FLAG_THRESHOLD`) -> `flagged` (alert, no block)
  - Attack with `confidence < 0.70` -> `logged` (flow stored, no alert)
  - Severities: `U2R = critical`, `DoS = high`, `R2L = high`, `Probe = medium`.

### 5.2 Deep Autoencoder — Secondary Anomaly Detector (`ml/autoencoder.py`, `ml/train_autoencoder.py`)
- **Architecture:** Symmetric CPU MLP (`76 -> 64 -> 32 -> 12 -> 32 -> 64 -> 76`, `ReLU`, `Dropout(0.1)` in encoder), trained with `MSELoss` and `Adam(lr=0.001, weight_decay=1e-5)`.
- **Preprocessing:** Fitted solely on Normal training data (`48,486` rows): dense `OneHotEncoder(handle_unknown="ignore")`, `log1p` + `StandardScaler` on 16 skewed numeric columns, and `StandardScaler` on 22 remaining numeric columns.
- **Thresholds (frozen on `6,061` held-out Normal calibration rows):**
  - `p90`: `0.064866` | `p95`: `0.119902` | **`p97.5` (active default): `0.210598`** | `p99`: `0.422883`

### 5.3 Hybrid Decision Matrix (`backend/hybrid.py`)

| Random Forest | Autoencoder (`MSE > 0.210598`) | `detection_status` | `detection_source` | Action & Severity |
|---|---|---|---|---|
| `Normal` | `Normal` | `Normal` | `none` | `allowed` (no alert) |
| `Normal` | `Anomalous` | `Suspicious anomaly — flag for investigation` | `Autoencoder` | `flagged`, `severity="medium"` (**never proposes/applies block**) |
| `Attack` | `Normal` | `Attack detected by classifier` | `Random Forest` | Preserves `decide()` (`logged`/`flagged`/`blocked`), RF severity |
| `Attack` | `Anomalous` | `Attack detected with additional anomaly evidence` | `Both` | Preserves `decide()` (never upgrades `flagged` to `blocked`), RF severity |

---

## 6. HITL Approvals, Traffic Controls & Policy Precedence

### Policy Precedence
| Priority | Policy | Storage | Behavior |
|---:|---|---|---|
| **1** | **Manual Admin Block** | `blocklist` (`blocked_by='admin'`) | Immediate emergency containment (`ADMIN` only); drops traffic pre-inference and writes a linked `ADMIN` override audit record (`is_manual_override=1`). Always supersedes Allowlist; adding an Allowlist over an active manual block requires `force=true` (`409` otherwise). |
| **2** | **Explicit Allowlist** | `ip_policies` (`policy_type='allowlist'`) | Overrides automatic/ML blocks (`action="allowed"`, `detection_source="Allowlist"`). |
| **3** | **Approved ML / Active Auto Block** | `blocklist` (`blocked_by='ml_approved'`) | Created **only** upon human approval of an ML `BLOCK` proposal; drops matching subsequent traffic until expiration or rollback. |
| **4** | **Default Evaluation** | `flows` / `alerts` | Evaluates RF + AE and enqueues `PENDING` `BLOCK` proposals if confidence `>= 0.95`. |
| **Flag** | **Monitor-only** | `ip_policies` (`policy_type='monitor'`) | Non-blocking observation flag appending `[Monitor-only active]` to reasons. |

### Approval Workflow Rules
- **Idempotency (`POST /approvals`):** Submitting a duplicate `BLOCK` request for an IP that already has a `PENDING` `BLOCK` returns HTTP `200` with the existing request (`already_exists: true`) rather than creating duplicates or returning `409`; new requests return HTTP `201` (`already_exists: false`). Terminal requests (`APPROVED`, `REJECTED`, `EXPIRED`) remain immutable (`409` on re-review).
- **Duration Selection & RBAC:** Both `ADMIN` and `ANALYST` may select `5`, `15` (default), `30`, `60`, `360`, or `1440` minutes upon approval, with `expires_at` computed from actual approval execution time; `permanent: true` (`expires_at = NULL`) is restricted to `ADMIN` (`ANALYST` receives HTTP `403`).
- **Rejection & Expiry:** `REJECTED` and `EXPIRED` requests set `execution_status="SKIPPED"`, `firewall_status="SKIPPED"`, and never write `blocklist` rows or touch the firewall adapter.

---

## 7. Controlled Firewall Enforcement & Monitoring

Implemented in `backend/firewall.py` and surfaced in **Firewall Monitor** (`dashboard/src/components/FirewallEnforcementPanel.tsx`):

- **`FirewallAdapter` Contract:** `add_block(ip, duration, reason)`, `remove_block(ip)`, `get_status(ip)`, and `health_check()`.
- **Permitted Adapters (Real OS Enforcement Disabled):**
  - `DryRunFirewallAdapter` (`adapter_name="dry_run"`, default): Non-destructive development adapter recording intended rules without OS changes.
  - `MockFirewallAdapter` (`adapter_name="mock"`): Deterministic in-memory adapter with TTL expiry and failure-injection hooks for tests.
  - Attempting `THREATLENS_FIREWALL_ENABLED=true` or OS adapters (e.g. `pf`) raises `FirewallError`.
- **Protected-IP Safety Guard (`ProtectedIPError`):** Refuses loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, resolved local host IPs, `THREATLENS_GATEWAY_IP`, `THREATLENS_PROTECTED_IPS`, and the caller's request IP.
- **Transactional Rollback & Retry:** If adapter `add_block()` fails during approval, SQLite savepoint `block_exec` rolls back the `blocklist` write, sets `execution_status="FAILED"` / `firewall_status="FAILED"` / `rollback_status="ROLLED_BACK"`, and records `EXECUTION_FAILED` audit metadata. If post-adapter SQLite persistence fails, compensating `adapter.remove_block()` reverts the rule. Admins can retry failed approvals (`POST /approvals/{id}/execute`), roll back active rules (`POST /approvals/{id}/rollback`), sync expired blocks (`POST /firewall/sync-expired`), or run non-destructive dry-run verification (`POST /firewall/dry-run-test`).

---

## 8. Authentication, RBAC & Notifications

- **Auth & Sessions:** Passwords hashed with Argon2id; login attempts rate-limited in `auth_login_attempts`; authenticated sessions issue SHA-256-hashed server tokens stored in HttpOnly `threatlens_session` cookies plus `X-CSRF-Token` validation on state-changing routes.
- **Bootstrap:** First administrator account is initialized locally via `python -m backend.bootstrap_admin` (or optionally via `POST /auth/bootstrap` if `THREATLENS_BOOTSTRAP_TOKEN` is set).
- **Roles:**
  - `ADMIN`: Full user provisioning (`GET/POST /auth/users`, `PATCH /auth/users/{id}`), manual Traffic Controls / `/blocklist` overrides, permanent approval blocks, firewall retries/rollbacks/dry-run tests/expiry sync, `/reset`, plus all `ANALYST` permissions.
  - `ANALYST`: Read telemetry, run `/predict`, propose/approve/reject temporary blocks, read **Firewall Monitor**, manage notifications, and run AI analyst/chat investigations (mutating admin actions return HTTP `403`).
- **Notifications:** Approval lifecycle transitions (`APPROVAL_CREATED`, `APPROVAL_APPROVED`, `APPROVAL_REJECTED`, `APPROVAL_EXPIRED`) generate idempotent persistent notifications visible in the dashboard header bell.

---

## 9. AI Security Analyst Layer

Located in `backend/ai/` and integrated in **Alerts** and **AI Security Analyst**:
- **Alert Explanation (`POST /ai/explain-alert/{alert_id}`):** Cached Pydantic-validated `AlertExplanationReport` (`?refresh=true` regenerates).
- **Deterministic Incident Correlation & Investigation (`GET /ai/incidents`, `POST /ai/investigate/{incident_id}`):** Groups alerts by `(src_ip, attack_category)` across 30-minute gaps (`ai_sync_state` triggers avoid redundant re-correlation when no alert changes occur).
- **Controlled Security Chat (`POST /ai/chat`):** Bounded read-only SQLite evidence slices with strict separation of `observed_facts` and `interpretations`, untrusted text sanitization, and zero policy mutation privileges.

---

## 10. Dataset Information (NSL-KDD)

Production ThreatLens uses NSL-KDD (`43` raw columns: `41` features + attack subtype + `difficulty`):

| File | Rows | Role in Production |
|---|---:|---|
| `data/KDDTrain+.txt` | 125,973 | `90%` train (`113,375`) / `10%` stratified validation (`12,598`) for RF; Normal-only `80/10/10` within train split for Autoencoder |
| `data/KDDTest+.txt` | 22,544 | Offline frozen evaluation & simulator replay source (`simulator/replay.py`) |

---

## 11. Model Evaluation & Isolated Research Modules

### 11.1 Production Random Forest (`ml/artifacts/metrics.json` & `ml/evaluate.py`)

| Evaluation Split | Rows | 5-Class Acc | Binary Acc | Binary Prec | Binary Rec | Binary F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Validation (10% `KDDTrain+`)** | 12,598 | 0.9994 | 0.9994 | 0.9993 | 0.9993 | 0.9993 | 0.0006 |
| **Test (`KDDTest+`)** | 22,544 | 0.7457 | 0.7578 | 0.9662 | 0.5953 | 0.7367 | 0.0275 |

**`KDDTest+` Per-Class Recall (Random Forest):** `Normal = 97.25%` (`9,711`), `DoS = 77.29%` (`7,460`), `Probe = 61.63%` (`2,421`), `R2L = 3.50%` (`2,885`), `U2R = 10.45%` (`67`). Known subtype recall = `76.52%`; unseen 17 subtypes recall = `18.37%`.

### 11.2 Production Autoencoder (`KDDTest+` Offline Audit, `ROC-AUC = 0.9702`, `PR-AUC = 0.9700`)

| Threshold | Acc | Prec | Recall | F1 | Test FPR | Unseen Subtype Rec |
|---|---:|---:|---:|---:|---:|---|
| `p95` (`0.119902`) | 0.8695 | 0.9519 | 0.8117 | 0.8762 | 0.0542 | 80.00% |
| **`p97.5` (`0.210598`, active)** | **0.8485** | **0.9698** | **0.7574** | **0.8505** | **0.0312** | **70.67%** |
| `p99` (`0.422883`) | 0.7410 | 0.9864 | 0.5526 | 0.7083 | 0.0101 | 39.41% |

*(On `KDDTrain+` IID Normal validation, `p97.5` achieved `0.9100` accuracy, `0.9666` precision, `0.8354` recall, `0.8962` F1, `0.0251` FPR.)*

### 11.3 Isolated Zeek & Generalization Research (Non-Production)
Kept strictly separate from production NSL-KDD inference and `data/netguard.db`:
- **Zeek Ingestion & Causal Host Windows (`zeek/`):** Incremental JSON log collector (`conn.log`, `dns.log`, `ssl.log`, `quic.log`, `x509.log`), deterministic per-UID enrichment (`zeek_v1`), missingness preservation, and bounded causal 60-second source-IP aggregation (`zeek_v1_host_window` in `zeek/windowing.py`).
- **Zeek-Native ML Pipeline & IoT-23 Generalization (`ml/zeek/`, `experiments/zeek*`):** Scenario-split benchmarks across 9 IoT-23 captures (`188,349` flows) showing destination-port shortcuts in initial `RF` (`14.58%` unseen-scenario recall) vs. port-free behavioral `RF_4` (`experiments/zeek_rf4/`, `97.27%` held-out test recall, `99.98%` non-SYN recall, while exposing `37.76%` unseen benign `FPR` due to distribution shift across captures).
- **NF-UNSW-NB15-v2 & NSL-KDD Subtype Benchmarks (`experiments/`):** Audited attack-family holdout experiments (`Backdoor/Worms/Shellcode` and `Exploits`) and NSL-KDD subtype holdout reports.

---

## 12. Backend API Endpoints

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`. Except `/health`, `/auth/bootstrap-status`, `/auth/bootstrap`, and `/auth/login`, all endpoints require an authenticated session cookie (plus `X-CSRF-Token` on `POST`/`PATCH`/`DELETE`).

### Authentication & Users
| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| `GET` | `/auth/bootstrap-status` | Public | Check whether initial `ADMIN` creation is required and API bootstrap state |
| `POST` | `/auth/bootstrap` | Public (token-gated) | Create initial `ADMIN` when user table is empty |
| `POST` | `/auth/login` | Public (rate-limited) | Verify Argon2id password and set session + CSRF cookies |
| `POST` | `/auth/logout` | Authenticated | Revoke server session and clear cookies |
| `GET` | `/auth/me` | Authenticated | Return current user profile and CSRF token |
| `GET` | `/auth/users` | `ADMIN` | List operator accounts |
| `POST` | `/auth/users` | `ADMIN` | Create `ADMIN` or `ANALYST` account |
| `PATCH` | `/auth/users/{user_id}` | `ADMIN` | Update role, active flag, or password safely |

### Detection, Telemetry & Traffic Controls
| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| `GET` | `/health` | Public | Service status and RF model load check |
| `GET` | `/hybrid-status` | Authenticated | RF/AE readiness, `ae_threshold`, and hybrid counts |
| `POST` | `/predict` | Authenticated | Enforce Traffic Controls precedence, run RF + AE, store flow/alert, enqueue `PENDING` ML block approval if `>= 0.95` |
| `GET` | `/alerts` | Authenticated | Newest alerts (`limit` `1–500`, optional `attack_type`) |
| `GET` | `/stats` | Authenticated | KPI metrics, attack counts, 30-min buckets, latency |
| `GET` | `/blocklist` | Authenticated | Active non-expired SQLite blocklist policy rows |
| `POST` | `/blocklist` | `ADMIN` | Emergency direct block + linked `ADMIN` override approval audit + adapter sync |
| `DELETE` | `/blocklist/{ip}` | `ADMIN` | Deactivate SQLite blocklist rows and remove adapter rule |
| `GET` | `/traffic-controls` | Authenticated | Active policies, conflict warnings, monitored host stats, audit history |
| `POST` | `/traffic-controls` | `ADMIN` | Save `block`, `allowlist`, or `monitor` policy (`409` on conflict unless `force=true`) |
| `DELETE` | `/traffic-controls/{policy_type}/{ip}` | `ADMIN` | Remove manual/auto policy and record audit |
| `POST` | `/reset` | `ADMIN` | Reset telemetry/alerts/policies/incidents/approvals/notifications while preserving users & sessions |

### HITL Approvals, Notifications & Firewall Monitoring
| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| `GET` | `/approvals` | Authenticated | List approvals (`status`, `origin`, `alert_id`, `limit`) with counts |
| `GET` | `/approvals/{approval_id}` | Authenticated | Retrieve approval detail and chronological audit history |
| `POST` | `/approvals` | Authenticated | Idempotently submit/reuse `PENDING` approval request (`201` new / `200` existing) |
| `POST` | `/approvals/{approval_id}/approve` | `ADMIN`/`ANALYST` | Approve `PENDING` request (duration selectable; `permanent=true` requires `ADMIN`) |
| `POST` | `/approvals/{approval_id}/reject` | `ADMIN`/`ANALYST` | Reject `PENDING` request without touching blocklist or adapter |
| `POST` | `/approvals/{approval_id}/execute` | `ADMIN` | Idempotently execute or retry an `APPROVED` `BLOCK` request |
| `POST` | `/approvals/{approval_id}/rollback` | `ADMIN` | Roll back executed enforcement on adapter and SQLite policy |
| `GET` | `/firewall/status` | Authenticated | Adapter health, mode (`DRY RUN`/`MOCK`), `os_enforcement_status="DISABLED"`, SQLite count |
| `GET` | `/firewall/overview` | Authenticated | Adapter health, aggregate counts, active simulated rules, execution audit history |
| `GET` | `/firewall/status/{ip}` | Authenticated | SQLite policy blocked state, protected-IP check, and adapter rule status |
| `POST` | `/firewall/dry-run-test` | `ADMIN` | Non-destructive dry-run & protected-IP check (zero DB or OS mutations) |
| `POST` | `/firewall/sync-expired` | `ADMIN` | Expire stale temporary blocks and clear matching adapter rules |
| `GET` | `/notifications` | Authenticated | Persistent notifications (`unread_only`, `limit`) |
| `GET` | `/notifications/unread-count` | Authenticated | Unread notification count |
| `POST` | `/notifications/{id}/read` | Authenticated | Mark one notification read |
| `POST` | `/notifications/read-all` | Authenticated | Mark all notifications read |

### AI Security Analyst
| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| `GET` | `/ai/status` | Authenticated | Non-secret AI config readiness & incident summary |
| `POST` | `/ai/explain-alert/{alert_id}` | Authenticated | Cached Pydantic-validated alert explanation (`?refresh=false`) |
| `GET` | `/ai/incidents` | Authenticated | Correlated incident list synced via SQLite revision triggers |
| `GET` | `/ai/incidents/{incident_id}` | Authenticated | Incident evidence, policies, and cached report |
| `POST` | `/ai/investigate/{incident_id}` | Authenticated | Cached incident investigation report (`?refresh=false`) |
| `POST` | `/ai/chat` | Authenticated | Grounded read-only SQLite SOC chat |

---

## 13. Database Design

`backend/db.py` initializes 14 tables in SQLite **WAL mode** (`data/netguard.db` via `DB_PATH`) with migration-safe column checks and immutability/revision triggers:

| Table | Purpose |
|---|---|
| `flows` | Per-flow classification, confidence, AE MSE, `detection_source`, and action |
| `alerts` | Confirmed attack alerts (`>= 0.70`) and unconfirmed AE anomaly flags |
| `blocklist` | Application-level IP blocks (`enforcement_state`, `firewall_adapter`, `approval_id`, TTL) |
| `ip_policies` | Administrator `allowlist` and `monitor` host policies |
| `policy_audit` | Audit log for manual policy creates, updates, conflicts, rollbacks, and removals |
| `approval_requests` | HITL `PENDING`/`APPROVED`/`REJECTED`/`EXPIRED` proposals, durations, execution & firewall telemetry, rollback fields |
| `approval_audit_history` | Append-only audit events protected by `BEFORE UPDATE`/`BEFORE DELETE` SQLite triggers |
| `notifications` | Persistent idempotent in-app notifications linked to approval lifecycle events |
| `users` | Operator accounts (`username`, Argon2id `password_hash`, `role`, `is_active`) |
| `sessions` | Revocable server-side sessions (`token_hash`, `csrf_token`, TTL, client metadata) |
| `auth_login_attempts` | Sliding-window login failure tracking for brute-force rate limiting |
| `ai_incidents` | Deterministic `(src_ip, attack_category, 30m window)` security incident clusters |
| `ai_investigations` | Cached LLM JSON reports (`alert` and `incident` targets) |
| `ai_sync_state` | Persistent `alert_revision` maintained via `INSERT`/`UPDATE`/`DELETE` triggers on `alerts` |

---

## 14. Dashboard Views & Screenshots

Navigate the authenticated SOC dashboard (`http://localhost:5173`):
- **Overview:** KPI summary cards, 30-minute traffic chart, attack distribution donut, Recent Alerts (with **Request Approval**, `Pending #id`, **Explain with AI**, and ADMIN overrides), System Status, and Top Suspicious IPs.
- **Traffic Monitor:** Live flow telemetry + observed host summary with **Send to Traffic Controls**.
- **Traffic Controls (`ADMIN` writes / `ANALYST` read):** Manage Manual Blocks, Allowlists, Monitor-only policies, conflict detection, and audit log.
- **Approvals:** Filterable queue (`Pending`, `Approved`, `Rejected`, `Expired`; origin `ML`/`ADMIN`/`AUTO`), reviewer duration selector, Approve/Reject actions, and immutable audit timeline.
- **Firewall Monitor:** **OS FIREWALL ENFORCEMENT: DISABLED** banner, adapter health/mode (`DRY RUN`/`MOCK`), 5 enforcement counters, active simulated rules table, execution/error/rollback history with retry & rollback controls, and ADMIN dry-run + protected-IP checker.
- **AI Security Analyst:** Grounded alert explanations, correlated incident investigation reports, and read-only evidence chat.
- **Blocklist / Alerts / Analysis / User Management (`ADMIN`) / Settings:** Dedicated operational panels with live header search and notification bell.

---

## 15. Installation & Setup (macOS)

**Prerequisites:** macOS with Python `3.10+` and Node.js (`18+`) with `npm`.

1. **Clone and install Python dependencies:**
   ```bash
   git clone https://github.com/lokesh701449/ThreatLens.git
   cd ThreatLens
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Install React dashboard dependencies:**
   ```bash
   cd dashboard && npm install && cd ..
   ```

3. **Configure environment variables:**
   Copy `.env.example` to `.env` (never commit `.env`):
   ```bash
   cp .env.example .env
   ```
   Edit `.env` to set your Groq / OpenAI-compatible `AI_API_KEY` and review optional security/firewall variables (`THREATLENS_FIREWALL_ADAPTER=dry_run`, `THREATLENS_FIREWALL_ENABLED=false`, session TTLs).

4. **Download NSL-KDD datasets into `data/`:**
   ```bash
   mkdir -p data
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt" -o data/KDDTrain+.txt
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt" -o data/KDDTest+.txt
   ```

5. **Train models (only if `ml/artifacts/` files are missing):**
   ```bash
   .venv/bin/python -m ml.train
   .venv/bin/python -m ml.train_autoencoder
   ```

6. **Bootstrap initial administrator account:**
   ```bash
   .venv/bin/python -m backend.bootstrap_admin
   ```

### Environment Variables Reference

| Variable | Default | Purpose |
|---|---|---|
| `DB_PATH` | `data/netguard.db` | SQLite database path |
| `MODEL_PATH` | `ml/artifacts/model.joblib` | Random Forest artifact path |
| `AE_MODEL_PATH` / `AE_PREPROCESSOR_PATH` / `AE_META_PATH` | `ml/artifacts/autoencoder.*` | Autoencoder artifacts |
| `AE_THRESHOLD` | `0.210598` (from metadata) | Optional Autoencoder MSE override |
| `BLOCK_THRESHOLD` / `FLAG_THRESHOLD` | `0.95` / `0.70` | RF confidence thresholds |
| `BLOCK_MINUTES` | `15` | Default block duration in minutes |
| `THREATLENS_SESSION_TTL_MINUTES` | `480` | Session cookie TTL (`1–43200`) |
| `THREATLENS_COOKIE_SECURE` | `auto` | HttpOnly cookie `Secure` flag (`auto`/`true`/`false`) |
| `THREATLENS_LOGIN_MAX_ATTEMPTS` / `THREATLENS_LOGIN_WINDOW_SECONDS` | `5` / `300` | Login brute-force lockout window |
| `THREATLENS_BOOTSTRAP_TOKEN` | *(unset)* | Enables `POST /auth/bootstrap` when set |
| `THREATLENS_FIREWALL_ADAPTER` | `dry_run` | Controlled adapter (`dry_run` or `mock`) |
| `THREATLENS_FIREWALL_ENABLED` | `false` | Must remain `false` (real OS firewall disabled) |
| `THREATLENS_PROTECTED_IPS` / `THREATLENS_GATEWAY_IP` | *(unset)* | Additional management/gateway IPs refused by firewall adapter |
| `AI_PROVIDER` / `AI_API_KEY` / `AI_MODEL` / `AI_BASE_URL` | `groq` / `.env` / `openai/gpt-oss-120b` | LLM API configuration (`GROQ_API_KEY` alias supported) |

---

## 16. Running the System & Traffic Simulator

Open three terminals from the project root:

**Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`):**
```bash
.venv/bin/uvicorn backend.main:app --reload --port 8000
```

**Terminal 2 — React SOC Dashboard (`http://localhost:5173`):**
```bash
cd dashboard && npm run dev
```

**Terminal 3 — Authenticated Traffic Replay Simulator (`simulator/replay.py`):**
```bash
.venv/bin/python -m simulator.replay --scenario demo --username <your_admin_or_analyst>
```
Options: `--file`, `--scenario` (`demo` | `normal-only` | `attack-only` | `mixed`), `--rate`, `--limit`, `--username`, `--password` (or `THREATLENS_USERNAME` / `THREATLENS_PASSWORD`; prompts interactively if omitted).

---

## 17. Testing & Verification

```bash
# Run all 133 backend, ML, Zeek, auth, HITL, AI, and firewall unit/integration tests
.venv/bin/pytest -q

# Run frontend TypeScript validation and Vite production build
cd dashboard && npx tsc --noEmit && npm run build
```

Verified suite breakdown (`133` tests across `16` test files):
- `tests/test_policy.py` (`17`): threshold boundaries (`0.95`, `0.949`, `0.70`, `0.699`), severities, validation errors.
- `tests/test_api.py` (`11`): `/health`, `/predict`, validation/NaN/IPv6 checks, sanitized 422 responses, `/alerts`, `/stats`, `/blocklist`, `/reset`.
- `tests/test_hybrid.py` (`9`): all 4 hybrid matrix combinations, non-blocking AE invariant, fallback behavior, migrations.
- `tests/test_traffic_controls.py` (`6`): manual blocks, permanent blocks, allowlists, monitor-only mode, precedence `409` conflicts, expiry.
- `tests/test_ai_analyst.py` (`10`): alert explanations, caching, correlation, DB revision triggers, chat facts separation, error handling.
- `tests/test_auth.py` (`5`): Argon2id hashing, HttpOnly cookies, CSRF checks, rate limiting, `ADMIN` vs `ANALYST` RBAC, session expiry/revocation.
- `tests/test_approvals.py` (`7`): approval creation, idempotency, review transitions, expiry, append-only SQLite triggers, legacy migration.
- `tests/test_hitl_workflow.py` (`16`): ML queuing, deduplication, concurrent review safety, reviewer-selected durations, permanent admin-only blocks, emergency overrides, backfill.
- `tests/test_notifications.py` (`5`): lifecycle notifications, duplicate prevention, read/read-all, deleted-approval handling.
- `tests/test_firewall_enforcement.py` (`11`): `DryRunFirewallAdapter`, `MockFirewallAdapter`, zero OS-command AST safeguards, protected-IP refusals, approval-only gating, duplicate execution idempotency, expiry cleanup, rollback/compensating rollback, `/firewall/overview`, `/firewall/dry-run-test`, RBAC.
- `tests/test_zeek_*.py` (`36` across 6 files): Zeek parser/collector/normalizer (`16`), host-windowing (`6`), IoT-23 ML pipeline (`4`), generalization (`2`), `RF_4` dataset (`5`), and `RF_4` training (`3`).

---

## 18. Project Limitations & Future Improvements

### Current Limitations
- **Dataset Replay Telemetry:** `simulator/replay.py` replays static NSL-KDD rows rather than live packet capture; the `zeek/` ingestion pipeline is implemented and tested independently, not yet wired into FastAPI `/predict`.
- **No Real Host Firewall Mutation (By Design):** Phase 5 Step 1–2 enforce rules through `DryRunFirewallAdapter` / `MockFirewallAdapter` and SQLite policy tables; real macOS `pf` / Linux `nftables` adapters remain disabled.
- **Single-Worker Assumption:** SQLite concurrency, in-memory rate-limit/correlation caches, and the in-memory dry-run adapter assume a single-process Uvicorn deployment.
- **NSL-KDD & Zeek Generalization Gaps:** RF recall on unseen `KDDTest+` `R2L` (`3.50%`) and `U2R` (`10.45%`) subtypes remains low, and cross-scenario Zeek generalization shows elevated benign FPR (`37.76%` in `RF_4`) under device distribution shift.

### Future Improvements
- Phase 5 Step 3+: Controlled opt-in OS firewall adapter (e.g., macOS `pf` anchor table) behind strict allowlists, health checks, and operator-confirmed rollout.
- Real-time Zeek log collector streaming into dedicated `zeek_v1` backend inference endpoints.
- WebSocket push telemetry alongside 2-second REST polling.
