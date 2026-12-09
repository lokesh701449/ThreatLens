# ThreatLens — Hybrid ML Network Intrusion Detection & SOC Dashboard

ThreatLens is a full-stack Network Intrusion Detection System (NIDS) combining a supervised **Random Forest** multi-class classifier with an unsupervised **PyTorch Deep Autoencoder** anomaly detector, served through a **FastAPI** backend, persisted in **SQLite**, exercised by a **traffic replay simulator**, and monitored on a dark **React + TypeScript SOC dashboard**.

> **Scope & Honesty Notice:** ThreatLens is a prototype and research platform, **not a production firewall or inline IPS**. The simulator replays pre-computed **NSL-KDD** connection records with simulated IP addresses rather than capturing live packets, **Autoencoder anomalies are unconfirmed investigation signals rather than confirmed attacks**, and IP blocking is **simulated inside SQLite** (`data/netguard.db`) without modifying host firewall rules.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Key Features](#2-key-features)
3. [Technology Stack](#3-technology-stack)
4. [System Architecture Overview](#4-system-architecture-overview)
5. [Hybrid ML Detection Approach](#5-hybrid-ml-detection-approach)
6. [Dataset Information (NSL-KDD)](#6-dataset-information-nsl-kdd)
7. [Model Evaluation & Experimental Results](#7-model-evaluation--experimental-results)
8. [Backend API Endpoints](#8-backend-api-endpoints)
9. [Database Design](#9-database-design)
10. [Dashboard Screenshots](#10-dashboard-screenshots)
11. [Installation & Setup (macOS)](#11-installation--setup-macos)
12. [Running the System & Traffic Simulator](#12-running-the-system--traffic-simulator)
13. [Testing & Verification](#13-testing--verification)
14. [Project Limitations & Future Improvements](#14-project-limitations--future-improvements)

---

## 1. Problem Statement

Signature-based firewalls and traditional rule-based intrusion detection systems struggle when traffic deviates from known signatures or when new attack variants emerge. Conversely, pure unsupervised anomaly detectors suffer higher false-positive rates that make autonomous blocking risky. ThreatLens pairs a high-precision supervised **Random Forest** classifier with an unsupervised **Normal-only Deep Autoencoder** behind a transparent policy layer so known attack classes trigger deterministic responses while out-of-distribution flows are surfaced for analyst investigation without auto-blocking benign traffic.

---

## 2. Key Features

- **Hybrid Dual-Model Inference:** Runs a 5-class scikit-learn Random Forest (`ml/artifacts/model.joblib`) alongside an independent PyTorch Deep Autoencoder (`ml/artifacts/autoencoder.pt`) on every unblocked connection.
- **Conservative Policy & Safety Guardrails:** Random Forest owns all automatic blocking (`confidence >= 0.95`). Autoencoder anomalies can flag unusual traffic (`medium` severity) for investigation, but **never** auto-block an IP or raise an RF prediction to `blocked`.
- **Pre-Inference Blocklist Short-Circuit:** Actively blocked source IPs skip both ML models immediately (`action = "dropped_blocked_ip"`) until their 15-minute simulated TTL expires or an analyst unblocks them.
- **Migration-Safe SQLite Persistence:** Stores flows, hybrid alerts, and active blocklist state in WAL-mode SQLite (`sqlite3`, no ORM) with additive schema migration.
- **Enterprise-Style Dark SOC Dashboard:** React + TypeScript + Recharts UI polling every 2 seconds across **Overview**, **Traffic Monitor**, **Alerts**, **Analysis**, **Blocklist**, and **Settings**, distinguishing RF-classified attacks (`Random Forest`, `Both`) from unconfirmed anomalies (`Autoencoder`).
- **Timed Replay Simulator:** Replays NSL-KDD test records at configurable rates and scenarios without sending ground-truth labels to `/predict`.

---

## 3. Technology Stack

| Layer | Technologies |
|---|---|
| **Supervised ML** | Python `3.10+`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `matplotlib` |
| **Unsupervised ML** | `PyTorch` (`torch`, CPU inference) |
| **Backend API** | `FastAPI`, `Uvicorn`, `Pydantic` |
| **Database** | SQLite via Python standard library `sqlite3` (WAL mode) |
| **Simulator** | Python `requests` (`Session`), `argparse`, `ml.schema` |
| **SOC Dashboard** | `React 19`, `TypeScript`, `Vite 6`, `Recharts 3`, `Lucide React`, custom CSS |
| **Testing** | `pytest`, `httpx` (`TestClient`), `tsc --noEmit` |

---

## 4. System Architecture Overview

Incoming connection payloads flow from `simulator/replay.py` (or REST clients) to `POST /predict` in `backend/main.py`:

1. **Blocklist Check:** If `src_ip` is actively blocked in SQLite, ML inference is skipped (`dropped_blocked_ip`).
2. **Primary Classification:** Random Forest (`ml/artifacts/model.joblib`) classifies the 41 raw NSL-KDD features (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) and returns class confidence.
3. **Secondary Anomaly Detection:** Autoencoder (`ml/artifacts/autoencoder.pt` + `autoencoder_preprocessor.pkl`) computes MSE reconstruction error and compares against the frozen `p97.5` threshold (`0.210598`).
4. **Hybrid Decision Engine (`backend/hybrid.py`):** Combines RF policy (`backend/policy.py`) and AE anomaly status into `action`, `severity`, `detection_status`, `detection_source`, and `detection_reason`.
5. **Persistence & Dashboard:** Records are written to `data/netguard.db` and polled every 2 seconds by the React SOC dashboard via Vite's `/api` proxy.

See [docs/architecture.md](docs/architecture.md) for the full Mermaid flowchart and interview walkthrough.

---

## 5. Hybrid ML Detection Approach

### 5.1 Random Forest — Primary Classifier (`ml/train.py`)
- **Pipeline:** `ColumnTransformer` (`OneHotEncoder(handle_unknown="ignore")` on `protocol_type`, `service`, `flag`; passthrough on 38 numeric features) + `RandomForestClassifier(n_estimators=150, class_weight="balanced", random_state=42)`.
- **Policy (`backend/policy.py`):**
  - `Normal` -> `allowed` (no alert)
  - Attack with `confidence >= 0.95` (`BLOCK_THRESHOLD`) -> `blocked` (alert + 15-minute simulated block)
  - Attack with `0.70 <= confidence < 0.95` (`FLAG_THRESHOLD`) -> `flagged` (alert, no block)
  - Attack with `confidence < 0.70` -> `logged` (stored, no alert)
  - Severities: `U2R = critical`, `DoS = high`, `R2L = high`, `Probe = medium`.

### 5.2 Deep Autoencoder — Secondary Anomaly Detector (`ml/autoencoder.py`, `ml/train_autoencoder.py`)
- **Architecture:** Symmetric CPU MLP (`76 -> 64 -> 32 -> 12 -> 32 -> 64 -> 76`, `ReLU`, `Dropout(0.1)` in encoder), trained with `MSELoss` and `Adam(lr=0.001, weight_decay=1e-5)`.
- **Preprocessing:** Fitted exclusively on Normal training records (`48,486` rows): dense `OneHotEncoder(handle_unknown="ignore")` on 3 categoricals, `log1p` + `StandardScaler` on 16 heavy-tailed numeric columns, and `StandardScaler` on 22 remaining numeric columns.
- **Reconstruction Error & `p97.5` Threshold:** Normal training records are split `80%` fit / `10%` early stopping (`best_epoch=59`, `es_mse=0.044080`) / `10%` threshold calibration (`6,061` held-out Normal rows). Percentile thresholds are frozen before validation:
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

If the Autoencoder artifact is missing or fails at inference time, `/predict` fails open to Random Forest only and documents the fallback in `detection_reason`.

---

## 6. Dataset Information (NSL-KDD)

Production ThreatLens uses the NSL-KDD train and test datasets (`43` columns, comma-separated, no header: `41` features + raw attack label + `difficulty`, with `difficulty` dropped):

| File | Rows | Role in Production |
|---|---:|---|
| `data/KDDTrain+.txt` | 125,973 | 90% train (`113,375`) / 10% stratified validation (`12,598`) for RF; Normal-only `80/10/10` within train split for Autoencoder |
| `data/KDDTest+.txt` | 22,544 | Final RF evaluation and simulator replay source (never used for training or threshold tuning) |

Attack labels map to 5 classes (`ml/schema.py`): `Normal`, `DoS`, `Probe`, `R2L`, and `U2R`.

---

## 7. Model Evaluation & Experimental Results

### 7.1 Production Random Forest (`ml/artifacts/metrics.json`)

| Evaluation Split | Rows | 5-Class Acc | Binary Acc | Binary Prec | Binary Rec | Binary F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Validation (10% `KDDTrain+`)** | 12,598 | 0.9994 | 0.9994 | 0.9993 | 0.9993 | 0.9993 | 0.0006 |
| **Test (`KDDTest+`)** | 22,544 | 0.7457 | 0.7578 | 0.9662 | 0.5953 | 0.7367 | 0.0275 |

**`KDDTest+` Per-Class Recall (Random Forest):** `Normal = 97.25%` (`9,711`), `DoS = 77.29%` (`7,460`), `Probe = 61.63%` (`2,421`), `R2L = 3.50%` (`2,885`), `U2R = 10.45%` (`67`). `KDDTest+` drops relative to validation because `KDDTest+` contains attack subtypes absent from `KDDTrain+`.

### 7.2 Production Autoencoder (`iid_stratified` Validation Track, Binary Anomaly Detection)

*Note: The Autoencoder outputs a scalar reconstruction error (`Normal` vs `Anomaly`), not a 5-class label.*

| Threshold | Acc | Prec | Recall | F1 | Val FPR | ROC-AUC / PR-AUC |
|---|---:|---:|---:|---:|---:|---|
| `p95` (`0.119902`) | 0.9386 | 0.9434 | 0.9236 | 0.9334 | 0.0483 | `0.9836` / `0.9642` |
| **`p97.5` (`0.210598`, active)** | **0.9100** | **0.9666** | **0.8354** | **0.8962** | **0.0251** | `0.9836` / `0.9642` |
| `p99` (`0.422883`) | 0.8942 | 0.9848 | 0.7848 | 0.8735 | 0.0105 | `0.9836` / `0.9642` |

### 7.3 Isolated Research Experiments (`experiments/`, Non-Production)

To investigate distribution-shift generalization without modifying production artifacts, additional isolated experiments were conducted under `experiments/`:
- **NSL-KDD Unseen-Subtype Holdouts (`experiments/results/autoencoder_report.md`):** On `subtype_option_a` (held-out unseen subtypes), the Autoencoder at `p97.5` improved binary F1 to `0.8190` (`96.70%` `R2L` and `69.23%` `U2R` detection recall vs `0.00%` for baseline RF), while exposing a blind spot on `warezclient` (`subtype_option_b`, `11.35%` recall at `p97.5`) because its FTP traffic reconstructs similarly to `Normal`.
- **NF-UNSW-NB15-v2 Exploratory Benchmarks (`experiments/results/unsw_experiment_report.md`, `unsw_validation_audit.md`, `unsw_attack_holdout_report.md`):** Evaluated Random Forest, ExtraTrees, and a small PyTorch MLP on `2,390,275` NetFlow v2 records (deduplicated, with IPs and TTLs excluded in `Config B`: `0.9343` F1, `0.9992` recall, `0.00525` FPR across `396,697` validation flows, and `99.48%–100.00%` recall on attack-family holdouts). **UNSW-NB15 is research-only and is not integrated into the production ThreatLens pipeline.**

---

## 8. Backend API Endpoints

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Returns `{"status": "ok", "model_loaded": bool}` (primary RF readiness). |
| `GET` | `/hybrid-status` | Returns `{rf_model_loaded, ae_model_loaded, ae_threshold, ae_threshold_key, ae_anomalies_detected, unconfirmed_anomalies, rf_only_attacks, hybrid_both_detected, recent_flows_with_ae}`. |
| `POST` | `/predict` | Validates all 41 features (`422` on error), checks `blocklist`, runs RF + AE, applies `evaluate_hybrid()`, records flow/alert/block, and returns `{flow_id, timestamp, label, predicted_class, is_attack, confidence, anomaly_score, is_anomalous, detection_status, severity, detection_source, detection_reason, action, latency_ms}`. |
| `GET` | `/alerts` | Returns newest alerts first (`limit` default `50`, `1–500`; optional `attack_type`), including `anomaly_score`, `detection_source`, `detection_status`, and `detection_reason`. |
| `GET` | `/stats` | Returns `total_flows`, `total_attacks` (RF attacks only), `dropped_by_blocklist`, `active_blocks`, `attacks_by_type`, `flows_per_minute` (last 30 UTC minutes), `top_source_ips` (top 5), and `avg_latency_ms`. |
| `GET` | `/blocklist` | Returns active, non-expired simulated blocklist rows (`active = 1` and `expires_at > now`). |
| `POST` | `/blocklist` | Manually adds an IP block (`{ip, reason, minutes}`, `blocked_by="admin"`), preventing duplicates. |
| `DELETE` | `/blocklist/{ip}` | Unblocks an IP (`active = 0`) and returns updated row count. |
| `POST` | `/reset` | Clears `alerts`, `blocklist`, and `flows` tables for demo resets. |

---

## 9. Database Design

ThreatLens uses Python's built-in `sqlite3` module in **WAL mode** (`data/netguard.db`, configurable via `DB_PATH`) with UTC ISO-8601 timestamps and migration-safe `_ensure_columns()` in `backend/db.py`:

```sql
flows(
  id INTEGER PRIMARY KEY, ts TEXT, src_ip TEXT, dst_ip TEXT,
  protocol_type TEXT, service TEXT, label TEXT, confidence REAL,
  action TEXT, latency_ms REAL,
  anomaly_score REAL, is_anomalous INTEGER DEFAULT 0,
  detection_status TEXT, detection_source TEXT, detection_reason TEXT
)

alerts(
  id INTEGER PRIMARY KEY, flow_id INTEGER, ts TEXT, src_ip TEXT,
  attack_type TEXT, confidence REAL, severity TEXT, status TEXT DEFAULT 'new',
  anomaly_score REAL, is_anomalous INTEGER DEFAULT 0,
  detection_status TEXT, detection_source TEXT, detection_reason TEXT
)

blocklist(
  id INTEGER PRIMARY KEY, ip TEXT, reason TEXT, blocked_at TEXT,
  expires_at TEXT, blocked_by TEXT, active INTEGER DEFAULT 1
)
```

Indexes: `idx_flows_ts`, `idx_flows_src_ip`, `idx_alerts_ts`, `idx_blocklist_ip`.

---

## 10. Dashboard Screenshots

Replace these placeholders with screenshots captured from your running SOC dashboard (`http://localhost:5173`):

- `docs/screenshots/overview.png` — *Overview: 6 KPI cards, Traffic Overview line chart, Attack Distribution donut chart, Recent Alerts, and System Status.*
- `docs/screenshots/alerts.png` — *Alerts: Hybrid alerts table displaying `Anomaly MSE`, `Detection Source` (`Random Forest`, `Autoencoder`, `Both`), severity badges, and `Unconfirmed Anomaly` rows.*
- `docs/screenshots/blocklist.png` — *Blocklist: Active simulated blocks with expiry timestamps and manual `Unblock` actions.*

---

## 11. Installation & Setup (macOS)

**Prerequisites:** macOS with Python `3.10+` and Node.js (`18+`) with `npm`.

1. **Clone the repository:**
   ```bash
   git clone <repo-url>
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

4. **Place NSL-KDD datasets in `data/`:**
   Download `KDDTrain+.txt` (`125,973` rows) and `KDDTest+.txt` (`22,544` rows) into `data/`:
   ```bash
   mkdir -p data
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt" -o data/KDDTrain+.txt
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt" -o data/KDDTest+.txt
   ```

5. **Train the models (if artifacts are not present):**
   ```bash
   source .venv/bin/activate
   python -m ml.train
   python -m ml.train_autoencoder
   ```

### Optional Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `DB_PATH` | `data/netguard.db` | SQLite database path |
| `MODEL_PATH` | `ml/artifacts/model.joblib` | Random Forest artifact path |
| `AE_MODEL_PATH` | `ml/artifacts/autoencoder.pt` | Autoencoder weights path |
| `AE_PREPROCESSOR_PATH` | `ml/artifacts/autoencoder_preprocessor.pkl` | Autoencoder preprocessor path |
| `AE_META_PATH` | `ml/artifacts/autoencoder_meta.json` | Autoencoder metadata/threshold path |
| `AE_THRESHOLD` | `0.210598` (from metadata) | Optional numeric MSE threshold override |
| `BLOCK_THRESHOLD` | `0.95` | RF confidence threshold for auto-block |
| `FLAG_THRESHOLD` | `0.70` | RF confidence threshold for flagging |
| `BLOCK_MINUTES` | `15` | Auto-block duration in minutes |
| `API_URL` | `http://127.0.0.1:8000` | Target backend URL for simulator |

---

## 12. Running the System & Traffic Simulator

Open three terminals from the project root:

**Terminal 1 — Start FastAPI Backend (`http://127.0.0.1:8000`):**
```bash
source .venv/bin/activate
uvicorn backend.main:app --reload --port 8000
```

**Terminal 2 — Start React SOC Dashboard (`http://localhost:5173`):**
```bash
cd dashboard
npm run dev
```

**Terminal 3 — Run Traffic Replay Simulator:**
```bash
source .venv/bin/activate
python -m simulator.replay --scenario demo
```

### Simulator Options (`simulator/replay.py`)
- `--file`: NSL-KDD file path (default `data/KDDTest+.txt`).
- `--scenario`: `demo` | `normal-only` | `attack-only` | `mixed` (default `mixed`).
  - `demo`: 20s Normal at 5/s (`100` rows), 15s DoS at 15/s (`225` rows), 20s mixed at 5/s (`100` rows).
- `--rate`: Rows per second for non-demo scenarios (default `5.0`).
- `--limit`: Max rows to send (default unlimited).
- **Simulated IP assignment:** Normal traffic uses `10.0.0.2–10.0.0.60`; attack traffic uses `203.0.113.10–203.0.113.14`; destination is `10.0.1.10`. Ground-truth labels are never sent to `/predict`.

---

## 13. Testing & Verification

```bash
# Python unit, policy, API, and hybrid integration suite (uses temporary DBs)
source .venv/bin/activate
pytest -q

# Frontend TypeScript check and production bundle
cd dashboard
npx tsc --noEmit
npm run build
```

Test coverage (`34` tests total):
- `tests/test_policy.py` (`17` tests): threshold boundaries (`0.95`, `0.949`, `0.70`, `0.699`), severities, and validation errors.
- `tests/test_api.py` (`8` tests): `/health`, `/predict`, `/alerts`, `/stats`, `/blocklist`, expiry, unblock, and `/reset`.
- `tests/test_hybrid.py` (`9` tests): all 4 hybrid matrix outcomes, non-blocking AE invariant, missing/failing AE fallback, RF inference error handling, and legacy SQLite migration safety.

---

## 14. Project Limitations & Future Improvements

### Current Limitations
- **Replay-Based Simulation Only:** `simulator/replay.py` replays pre-computed NSL-KDD records with simulated IP addresses rather than performing live packet capture or NetFlow extraction.
- **Simulated SQLite Blocking:** Blocking updates the SQLite `blocklist` table only and does not configure `pf`, `iptables`, or OS firewall rules.
- **Autoencoder Trade-Offs:** Autoencoder flags (`~2.5%` Normal FPR at `p97.5`) indicate statistical deviation (`Suspicious Anomaly`), not confirmed attack class, and miss stealthy attacks whose features mimic normal traffic (e.g., `warezclient`).
- **NSL-KDD Benchmark Age & Rare-Class Recall:** Production RF recall on `KDDTest+` `R2L` (`3.50%`) and `U2R` (`10.45%`) remains low due to unseen test subtypes and dataset age.
- **Pending Live Browser DOM Check:** TypeScript compilation and Vite production builds pass, while automated Chrome DevTools rendering checks require enabling Chrome remote debugging locally.

### Future Improvements
- Integrate live packet capture / flow feature extraction (e.g., Scapy or CICFlowMeter) behind an adapter layer.
- Add WebSocket `/ws/alerts` push updates to complement 2-second REST polling.
- Build analyst alert-acknowledgment workflows (`status` transitions from `new` -> `investigating` / `resolved`) and false-positive feedback loops.
- Explore calibrated ensembles and domain-adapted modern flow schemas before retiring NSL-KDD.
