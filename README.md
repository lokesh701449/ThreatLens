# ThreatLens — AI-Driven Real-Time Network Traffic Anomaly Detection System

ThreatLens is an educational Network Detection and Response (NDR) prototype that combines machine learning intrusion classification on the NSL-KDD dataset, a FastAPI inference and policy backend, SQLite persistence with simulated IP blocklisting, a traffic replay simulator, and a React + TypeScript SOC dashboard.

> **Important Scope Notice:** ThreatLens is a student prototype, **not a production-ready IDS/IPS**. It replays pre-computed NSL-KDD connection records with simulated IP addresses rather than capturing live network packets, and IP blocking is **simulated inside a SQLite table** (`data/netguard.db`) without modifying the operating system firewall.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Project Objectives](#2-project-objectives)
3. [Key Features](#3-key-features)
4. [System Architecture](#4-system-architecture)
5. [Technology Stack](#5-technology-stack)
6. [Machine Learning Workflow](#6-machine-learning-workflow)
7. [Dataset — NSL-KDD](#7-dataset--nsl-kdd)
8. [Model Training and Evaluation Results](#8-model-training-and-evaluation-results)
9. [Detection Policy and Severity Levels](#9-detection-policy-and-severity-levels)
10. [Backend API Endpoints](#10-backend-api-endpoints)
11. [Database Design](#11-database-design)
12. [React Dashboard Features](#12-react-dashboard-features)
13. [Project Directory Structure](#13-project-directory-structure)
14. [Installation and Setup](#14-installation-and-setup)
15. [Running the System](#15-running-the-system)
16. [Example API Requests](#16-example-api-requests)
17. [Testing and Verification](#17-testing-and-verification)
18. [Current Limitations](#18-current-limitations)
19. [Future Improvements](#19-future-improvements)

---

## 1. Problem Statement

Traditional rule-based security tools such as static firewalls and signature-based intrusion detection systems (IDS) rely on predefined rules and known attack signatures. When traffic patterns shift or unfamiliar attack variants appear (such as flooding DoS bursts, probing scans, or unauthorized access attempts), manual log inspection does not scale and administrators often react after damage occurs.

## 2. Project Objectives

- Train a reproducible multi-class Random Forest pipeline on the NSL-KDD dataset (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) using only training data for fitting and internal validation, and evaluate honestly on `KDDTest+`.
- Serve low-latency flow predictions via a FastAPI REST backend that loads the trained model once at startup.
- Apply a confidence-based response policy (`allowed`, `logged`, `flagged`, `blocked`) and store flows, alerts, and temporary blocklist entries in SQLite.
- Replay NSL-KDD rows as a timed stream with simulated IP addresses without ever sending ground-truth labels to the inference endpoint.
- Visualize live KPIs, traffic trends, attack breakdowns, alerts, top suspicious IPs, and manual unblock/reset controls in a dark SOC-style React dashboard.

## 3. Key Features

- **End-to-End Scikit-Learn Pipeline:** Handles raw 41-feature connection payloads directly (`ColumnTransformer` with `OneHotEncoder(handle_unknown="ignore")` + numeric passthrough + `RandomForestClassifier`).
- **Pre-Inference Simulated Blocklist Drop:** Actively blocked source IPs skip ML inference and are immediately recorded with `action="dropped_blocked_ip"`.
- **Policy-Driven Alerting & Temporary Blocks:** High-confidence attacks (`>= 0.95`) create alerts and 15-minute expiring blocks; medium-confidence attacks (`0.70 <= confidence < 0.95`) create alerts without blocking.
- **Timed Traffic Replay Simulator:** Reproduces normal-only, attack-only, mixed, and 3-phase `demo` traffic bursts from `KDDTest+.txt`.
- **Dark SOC React Dashboard:** Polls the FastAPI backend every 2 seconds via Vite's `/api` proxy to display KPI cards, Recharts visualizations, latest 20 alerts, top 5 suspicious source IPs, manual IP unblocking, and demo data reset with confirmation.

## 4. System Architecture

```mermaid
flowchart LR
    Dataset["NSL-KDD Dataset (KDDTest+.txt)"] --> Simulator["Traffic Simulator (simulator/replay.py)"]
    Simulator -->|"POST /predict (41 features + simulated IPs, no label)"| API["FastAPI Backend (backend/main.py)"]
    API --> BlockCheck{"Source IP actively blocked in SQLite?"}
    BlockCheck -->|"Yes: skip ML model"| Drop["Record flow: action = dropped_blocked_ip"]
    BlockCheck -->|"No"| ML["ML Prediction (ml/artifacts/model.joblib)"]
    ML -->|"label + confidence"| Policy["Detection Policy (backend/policy.py)"]
    Policy -->|"allowed / logged / flagged / blocked"| Store["Store flows, alerts, and simulated blocklist"]
    Drop --> DB[("SQLite Database (data/netguard.db)")]
    Store --> DB
    DB -->|"GET /health, /stats, /alerts, /blocklist"| API
    API -->|"Vite /api proxy (2s poll + Unblock/Reset)"| Dashboard["React Dashboard (dashboard/)"]
```

---

## 5. Technology Stack

| Layer | Technologies |
|---|---|
| **Machine Learning** | Python (`3.10+`), `scikit-learn`, `pandas`, `numpy`, `joblib`, `matplotlib` |
| **Backend API** | `FastAPI`, `Uvicorn` (`uvicorn[standard]`), `Pydantic` |
| **Database** | SQLite via Python standard library `sqlite3` (WAL mode, no ORM) |
| **Traffic Simulator** | Python `requests` (`Session`), `argparse`, `ml.schema` |
| **Frontend Dashboard** | `React 19`, `TypeScript`, `Vite 6`, `Recharts 3`, `Lucide React`, custom CSS |
| **Testing** | `pytest`, `httpx` (FastAPI `TestClient`), `tsc --noEmit` |

---

## 6. Machine Learning Workflow

1. **Schema Enforcement (`ml/schema.py`):** Defines the exact 41 NSL-KDD feature names in file order (`3` categorical: `protocol_type`, `service`, `flag`; `38` numeric), drops the `difficulty` column, and maps raw attack names to the 5 target classes (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`). Any unmapped attack label raises a `ValueError` listing the unknown names.
2. **Stratified Split (`ml/train.py`):** Splits `KDDTrain+.txt` (`125,973` rows) into **90% training** (`113,375` rows) and **10% stratified validation** (`12,598` rows) using `random_state=42`. `KDDTest+.txt` (`22,544` rows) is never used for tuning.
3. **Pipeline Construction:**
   - `ColumnTransformer`: `OneHotEncoder(handle_unknown="ignore")` on categorical columns + `"passthrough"` on numeric columns.
   - `RandomForestClassifier(n_estimators=150, class_weight="balanced", n_jobs=-1, random_state=42)`.
   - The saved `Pipeline` accepts a single-row or multi-row pandas `DataFrame` with the 41 raw feature columns directly and outputs `predict_proba`.
4. **Artifact Output (`ml/artifacts/`):** Saves `model.joblib`, `metrics.json`, `confusion_matrix.png`, and `feature_importance.png` (top 15 features).

---

## 7. Dataset — NSL-KDD

ThreatLens uses the standard NSL-KDD train and test files (comma-separated, no header row, 43 columns per row: 41 features + raw label + difficulty score):

| File | Rows | Role |
|---|---:|---|
| `data/KDDTrain+.txt` | 125,973 | Split 90% train / 10% stratified validation |
| `data/KDDTest+.txt` | 22,544 | Final test evaluation and simulator replay source |

### Attack Class Mapping (`ml/schema.py`)

| Class | Mapped NSL-KDD Labels |
|---|---|
| `Normal` | `normal` |
| `DoS` | `back`, `land`, `neptune`, `pod`, `smurf`, `teardrop`, `apache2`, `mailbomb`, `processtable`, `udpstorm`, `worm` |
| `Probe` | `ipsweep`, `nmap`, `portsweep`, `satan`, `mscan`, `saint` |
| `R2L` | `ftp_write`, `guess_passwd`, `imap`, `multihop`, `phf`, `spy`, `warezclient`, `warezmaster`, `httptunnel`, `named`, `sendmail`, `snmpgetattack`, `snmpguess`, `xlock`, `xsnoop` |
| `U2R` | `buffer_overflow`, `loadmodule`, `perl`, `rootkit`, `ps`, `sqlattack`, `xterm` |

---

## 8. Model Training and Evaluation Results

The metrics below are recorded directly from `ml/artifacts/metrics.json` generated by `python -m ml.train` (`training_seconds: 5.11s`, Python `3.14.5`, `scikit-learn 1.9.1`, `pandas 3.1.2`):

### Validation vs. Test Overview

| Split | Rows | 5-Class Accuracy | Binary Accuracy | Binary Precision | Binary Recall | Binary F1 | False Positive Rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Validation (10% stratified)** | 12,598 | 0.9994 | 0.9994 | 0.9993 | 0.9993 | 0.9993 | 0.0006 |
| **Test (`KDDTest+`)** | 22,544 | 0.7457 | 0.7578 | 0.9662 | 0.5953 | 0.7367 | 0.0275 |

- **Prediction latency (`KDDTest+`):** `17.3053 ms` per single-row `predict_proba` call (`0.0060 ms` per record in batch mode).

### Per-Class Evaluation on `KDDTest+`

| Class | Precision | Recall | F1-Score | Support |
|---|---:|---:|---:|---:|
| `Normal` | 0.6452 | 0.9725 | 0.7757 | 9,711 |
| `DoS` | 0.9612 | 0.7729 | 0.8568 | 7,460 |
| `Probe` | 0.8349 | 0.6163 | 0.7091 | 2,421 |
| `R2L` | 0.9439 | 0.0350 | 0.0675 | 2,885 |
| `U2R` | 0.5385 | 0.1045 | 0.1750 | 67 |

### Honest Interpretation of Results

- Validation performance (`99.94%`) is much higher than `KDDTest+` (`74.57%`) because `KDDTest+` introduces attack subtypes not present in `KDDTrain+`.
- **Rare and unseen-subtype attack limits:** `R2L` recall (`3.50%`, 101 of 2,885) and `U2R` recall (`10.45%`, 7 of 67) are low on `KDDTest+`, causing many `R2L`/`U2R` test flows to be misclassified as `Normal` and lowering overall binary attack recall (`59.53%`).
- Conversely, false positives on `Normal` traffic (`2.75%` FPR on `KDDTest+`) can occasionally cross `BLOCK_THRESHOLD` (`>= 0.95`), which is why automatic blocks are temporary and manually reversible.

---

## 9. Detection Policy and Severity Levels

Implemented as a pure function `decide(label, confidence) -> (action, severity)` in `backend/policy.py`:

1. **Model Prediction:** Produces the highest-probability class (`Normal`, `DoS`, `Probe`, `R2L`, or `U2R`) and its `predict_proba` confidence (`0.0–1.0`).
2. **Policy Decision:** Maps `(label, confidence)` to one of four post-inference actions:

| Condition | Action | Alert Created | Simulated Block Created |
|---|---|---|---|
| `label == "Normal"` | `allowed` | No | No |
| Attack and `confidence >= 0.95` (`BLOCK_THRESHOLD`) | `blocked` | Yes | Yes (15 min default) |
| Attack and `0.70 <= confidence < 0.95` (`FLAG_THRESHOLD`) | `flagged` | Yes | No |
| Attack and `confidence < 0.70` | `logged` | No | No |

3. **Dropped Traffic (`dropped_blocked_ip`):** Distinct from model predictions and policy decisions—if `src_ip` already has an active, non-expired row in `blocklist` when `POST /predict` arrives, the backend **skips ML inference completely**, stores the flow with `label=null`, `confidence=null`, and `action="dropped_blocked_ip"`, and increments `dropped_by_blocklist`.

### Attack Severity Mapping

| Attack Class | Severity |
|---|---|
| `DoS` | `high` |
| `Probe` | `medium` |
| `R2L` | `high` |
| `U2R` | `critical` |

---

## 10. Backend API Endpoints

The FastAPI service (`backend/main.py`) loads `ml/artifacts/model.joblib` once at startup via `lifespan` and initializes SQLite tables in `data/netguard.db`. Interactive Swagger documentation is available at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Returns `{"status": "ok", "model_loaded": true \| false}`. |
| `POST` | `/predict` | Checks active blocklist; if unblocked, validates all 41 features (HTTP `422` if missing), runs the ML pipeline, applies `decide()`, stores the flow, creates alerts/blocks as needed, and returns `{flow_id, timestamp, label, is_attack, confidence, action, latency_ms}`. |
| `GET` | `/alerts` | Returns newest alerts first. Supports query parameters `limit` (default `50`, `1–500`) and optional `attack_type`. |
| `GET` | `/stats` | Returns `total_flows`, `total_attacks`, `dropped_by_blocklist`, `active_blocks`, `attacks_by_type`, `flows_per_minute` (last 30 UTC minutes), `top_source_ips` (top 5 attack sources), and `avg_latency_ms`. |
| `GET` | `/blocklist` | Returns all currently active (`active = 1` and `expires_at > now`) blocklist rows, newest first. |
| `POST` | `/blocklist` | Manually blocks an IP (`{ip, reason, minutes}`, `blocked_by="admin"`). Returns `already_blocked` instead of creating duplicate active entries. |
| `DELETE` | `/blocklist/{ip}` | Unblocks an IP by setting `active = 0` on active rows for that IP (`{"status": "unblocked", "ip": ..., "updated": ...}`). |
| `POST` | `/reset` | Clears all rows from `alerts`, `blocklist`, and `flows` (`{"status": "reset"}`). |

*(Note: `WS /ws/alerts` is listed as an optional Step 6 stretch item in `PROJECT_SPEC.md` and is not currently implemented.)*

---

## 11. Database Design

ThreatLens uses Python's built-in `sqlite3` module (no ORM) storing data in `data/netguard.db` (configurable via `DB_PATH`) with **WAL journal mode** (`PRAGMA journal_mode=WAL;`), `timeout=10.0`, and UTC ISO-8601 timestamps (`YYYY-MM-DDTHH:MM:SSZ`).

> **Simulated Blocking Note:** All enforcement happens solely inside the `blocklist` table in `data/netguard.db`. ThreatLens never executes firewall rules (`pf`, `iptables`, `ufw`, or Windows Firewall) or modifies host networking.

### Tables & Indexes (`backend/db.py`)

```sql
flows(
  id INTEGER PRIMARY KEY, ts TEXT, src_ip TEXT, dst_ip TEXT,
  protocol_type TEXT, service TEXT, label TEXT, confidence REAL,
  action TEXT, latency_ms REAL
)

alerts(
  id INTEGER PRIMARY KEY, flow_id INTEGER, ts TEXT, src_ip TEXT,
  attack_type TEXT, confidence REAL, severity TEXT, status TEXT DEFAULT 'new'
)

blocklist(
  id INTEGER PRIMARY KEY, ip TEXT, reason TEXT, blocked_at TEXT,
  expires_at TEXT, blocked_by TEXT, active INTEGER DEFAULT 1
)
```

Indexes created on startup: `idx_flows_ts` (`flows.ts`), `idx_flows_src_ip` (`flows.src_ip`), `idx_alerts_ts` (`alerts.ts`), and `idx_blocklist_ip` (`blocklist.ip`). Active block expiry is evaluated dynamically against current UTC time on reads.

---

## 12. React Dashboard Features

The frontend (`dashboard/`) is a React + TypeScript + Vite dark SOC interface running on port `5173` and proxying `/api/*` requests to `http://127.0.0.1:8000/*`. A single `setInterval` polls `/health`, `/stats`, `/alerts?limit=20`, and `/blocklist` every **2 seconds**:

- **Header (`Header.tsx`):** Displays dashboard title, current section name, live `API: Connected / Disconnected` status, and `Model: Loaded / Not Loaded` status.
- **Sidebar (`Sidebar.tsx`):** Provides navigation between **Overview**, **Traffic Analysis**, **Alerts**, and **Blocklist**, a **Reset Demo Data** button with a confirmation dialog (`Cancel` / `Confirm Reset`) that calls `POST /api/reset` and immediately refreshes all dashboard state, and a simulated-enforcement reminder.
- **Overview Section:**
  - **KPI Cards (`KPICards.tsx`):** Total Flows, Attacks Detected, Active Blocks, Dropped Flows, and Average Latency (`ms`).
  - **Network Traffic Chart (`TrafficChart.tsx`):** Recharts line chart of `flows_per_minute` (`Normal` vs. `Attack`) over the last 30 UTC minutes.
  - **Top Suspicious IPs (`TopSuspiciousIPs.tsx`):** Table of `top_source_ips` ranked by detected attack flow count.
- **Traffic Analysis Section:** Displays both `TrafficChart` and **Attack Distribution by Class** (`AttackChart.tsx`, Recharts bar chart for `DoS`, `Probe`, `R2L`, `U2R` from `attacks_by_type`).
- **Alerts Section (`AlertsTable.tsx`):** Displays the latest 20 alerts with formatted timestamps, source IP, attack type badge, confidence percentage, severity badge, and status.
- **Blocklist Section (`Blocklist.tsx`):** Lists active simulated blocks with per-row **Unblock** buttons (`DELETE /api/blocklist/{ip}`), row-level loading indicators, and instant refresh of blocklist and KPI counts.
- **Error Handling & Live Telemetry Status (`App.tsx`, `KPICards.tsx`):** Displays a top error banner when backend requests fail, falls back to `—` (`Unavailable`) on KPI cards rather than showing fabricated metrics, and renders a live telemetry status card indicating the 2-second polling interval, Vite proxy target, and last update timestamp.

---

## 13. Project Directory Structure

```text
ThreatLens/
|-- PROJECT_SPEC.md
|-- README.md
|-- requirements.txt
|-- .gitignore
|-- data/                          # KDDTrain+.txt, KDDTest+.txt, netguard.db (git-ignored)
|-- ml/
|   |-- __init__.py
|   |-- schema.py                  # 41-feature schema & NSL-KDD attack-to-class mapping
|   |-- train.py                   # 90/10 split, pipeline training, KDDTest+ evaluation
|   `-- artifacts/                 # model.joblib (git-ignored), metrics.json, PNG plots
|-- backend/
|   |-- __init__.py
|   |-- main.py                    # FastAPI app & REST endpoints
|   |-- db.py                      # sqlite3 connection, schema, queries, stats aggregation
|   |-- policy.py                  # decide(label, confidence) -> (action, severity)
|   `-- schemas.py                 # Pydantic request/response models
|-- simulator/
|   |-- __init__.py
|   `-- replay.py                  # NSL-KDD timed traffic replay client
|-- dashboard/
|   |-- package.json
|   |-- index.html
|   |-- vite.config.ts             # Dev server on :5173 & /api -> http://127.0.0.1:8000 proxy
|   |-- tsconfig.json
|   `-- src/
|       |-- main.tsx
|       |-- App.tsx
|       |-- api/
|       |   |-- client.ts          # Typed fetch client + ApiError handling
|       |   `-- types.ts           # TypeScript interfaces matching backend JSON
|       |-- components/
|       |   |-- AlertsTable.tsx
|       |   |-- AttackChart.tsx
|       |   |-- Blocklist.tsx
|       |   |-- Header.tsx
|       |   |-- KPICards.tsx
|       |   |-- Sidebar.tsx
|       |   |-- TopSuspiciousIPs.tsx
|       |   `-- TrafficChart.tsx
|       `-- styles/
|           `-- global.css
`-- tests/
    |-- sample_records.json        # Sample Normal and DoS rows from KDDTest+
    |-- test_policy.py             # Policy unit tests
    `-- test_api.py                # FastAPI integration tests (temporary SQLite DB)
```

---

## 14. Installation and Setup

**Prerequisites:** Python `3.10+` and Node.js with `npm`.

1. **Clone the repository and move into the project root:**
   ```bash
   git clone <repo-url>
   cd ThreatLens
   ```

2. **Create and activate a Python virtual environment, then install dependencies:**

   **macOS / Linux:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

   **Windows (PowerShell):**
   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. **Install frontend dependencies:**
   ```bash
   cd dashboard
   npm install
   cd ..
   ```

4. **Download the NSL-KDD dataset files into `data/`:**
   Place `KDDTrain+.txt` (`125,973` rows) and `KDDTest+.txt` (`22,544` rows) inside `data/`:
   ```bash
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt" -o data/KDDTrain+.txt
   curl -fsSL "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt" -o data/KDDTest+.txt
   ```
   *(If `curl` download is blocked on your network, download `KDDTrain+.txt` and `KDDTest+.txt` manually from the UNB Canadian Institute for Cybersecurity NSL-KDD page or Kaggle and place both files in `data/`.)*

5. **Train the ML model (run once from the project root):**
   ```bash
   python -m ml.train
   ```

### Optional Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DB_PATH` | `data/netguard.db` | Path to the SQLite database file |
| `MODEL_PATH` | `ml/artifacts/model.joblib` | Path to the trained `joblib` pipeline |
| `BLOCK_THRESHOLD` | `0.95` | Minimum attack confidence for auto-blocking |
| `FLAG_THRESHOLD` | `0.70` | Minimum attack confidence for alert flagging |
| `BLOCK_MINUTES` | `15` | Automatic temporary block duration in minutes |
| `API_URL` | `http://127.0.0.1:8000` | Target backend URL used by `simulator/replay.py` |

---

## 15. Running the System

Open three terminals from the project root (with `.venv` activated in terminals 1 and 3):

**Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`):**
```bash
source .venv/bin/activate
uvicorn backend.main:app --reload --port 8000
```

**Terminal 2 — React Dashboard (`http://localhost:5173`):**
```bash
cd dashboard
npm run dev
```

**Terminal 3 — Traffic Replay Simulator:**
```bash
source .venv/bin/activate
python -m simulator.replay --scenario demo
```

### Simulator Options (`simulator/replay.py`)

- `--file` (default `data/KDDTest+.txt`): Input NSL-KDD `.txt` file.
- `--scenario` (`demo` | `normal-only` | `attack-only` | `mixed`, default `mixed`):
  - `demo`: 20 s Normal-only at 5 rows/s (`100` rows), then 15 s DoS burst at 15 rows/s (`225` rows), then 20 s mixed at 5 rows/s (`100` rows).
- `--rate` (default `5`): Rows per second for non-demo scenarios.
- `--limit` (default unlimited): Maximum number of rows to send.
- **Simulated IP Pools:** Normal rows use `10.0.0.2–10.0.0.60`; attack rows use `203.0.113.10–203.0.113.14`; destination is `10.0.1.10`. True labels are never sent to the API.
- **Progress & Startup Checks:** Performs a startup `/health` check with up to `5` retry attempts at `1.5`-second intervals (exiting if the backend is unreachable), prints running summaries every `5` seconds (rows sent, per-action counts, active blocks), and outputs a final `True vs Predicted Summary` comparing local ground-truth labels against API predictions.

---

## 16. Example API Requests

```bash
# 1. Check API and model status
curl -s http://127.0.0.1:8000/health
# {"status":"ok","model_loaded":true}

# 2. Classify a flow (using the DoS sample payload from tests/sample_records.json, with .venv activated)
python -c "import json; print(json.dumps(json.load(open('tests/sample_records.json'))['dos']))" \
  | curl -s -X POST http://127.0.0.1:8000/predict \
      -H "Content-Type: application/json" \
      -d @-
# Example output (flow_id, timestamp, and latency_ms vary per run):
# {"flow_id":1,"timestamp":"2026-12-04T11:09:31Z","label":"DoS","is_attack":true,"confidence":1.0,"action":"blocked","latency_ms":72.112}

# 3. Inspect dashboard statistics and alerts
curl -s http://127.0.0.1:8000/stats
curl -s "http://127.0.0.1:8000/alerts?limit=20"

# 4. Manually block an IP, inspect active blocklist, and unblock an IP
curl -s -X POST http://127.0.0.1:8000/blocklist \
  -H "Content-Type: application/json" \
  -d '{"ip":"198.51.100.25","reason":"Manual test","minutes":15}'
curl -s http://127.0.0.1:8000/blocklist
curl -s -X DELETE http://127.0.0.1:8000/blocklist/203.0.113.10
# {"status":"unblocked","ip":"203.0.113.10","updated":1}

# 5. Clear demo flows, alerts, and blocklist entries
curl -s -X POST http://127.0.0.1:8000/reset
# {"status":"reset"}
```

---

## 17. Testing and Verification

**Run all Python unit and API integration tests** (uses temporary SQLite databases via `DB_PATH`, leaving `data/netguard.db` untouched):
```bash
source .venv/bin/activate
pytest -v
```
- `tests/test_policy.py` (`17` tests): Verifies `Normal`, all 4 attack classes and severities, exact thresholds (`0.95`, `0.949`, `0.70`, `0.699`), and invalid input errors.
- `tests/test_api.py` (`8` tests): Verifies `/health`, HTTP `422` on missing features, unknown categorical handling, Normal allow path, high-confidence DoS auto-block + subsequent `dropped_blocked_ip` skipping `model.predict_proba`, `/alerts`, `/stats`, duplicate-block prevention, expiry, `DELETE /blocklist/{ip}`, and `POST /reset`.

**Run frontend TypeScript and production build checks:**
```bash
cd dashboard
npx tsc --noEmit
npm run build
```

---

## 18. Current Limitations

- **Not Production-Ready:** Intended strictly as an academic prototype and demonstration system.
- **No Live Packet Capture:** Replays pre-computed NSL-KDD connection records instead of sniffing raw packets or extracting live network flows.
- **Simulated IP Addresses & Blocking:** NSL-KDD contains no IP addresses, so source/destination IPs are simulated by `simulator/replay.py`, and blocking only updates SQLite (`data/netguard.db`).
- **Low Recall on Rare Attack Classes (`R2L` & `U2R`):** On `KDDTest+`, `R2L` recall is `3.50%` and `U2R` recall is `10.45%` (`67` test samples), largely due to class imbalance and attack subtypes absent from `KDDTrain+`.
- **False-Positive Blocking Risk:** Legitimate flows misclassified with high confidence (`>= 0.95`) can be temporarily auto-blocked (observed during `normal-only` and `demo` replays).
- **Benchmark Age & Unimplemented Stretch Items:** NSL-KDD does not reflect modern encrypted/cloud traffic distributions, and `WS /ws/alerts` is not yet implemented.

---

## 19. Future Improvements

- Integrate live packet capture and flow feature extraction (e.g., Scapy or CICFlowMeter) to classify real network traffic.
- Add the WebSocket `/ws/alerts` push stream for event-driven alert updates without polling.
- Tune `BLOCK_THRESHOLD` using the 10% validation split (never `KDDTest+`) and run a `normal-only` false-positive safety test (`>= 500` rows).
- Compare alternative models (e.g., Gradient Boosting) and conduct unseen-attack holdout experiments.
- Add authentication/RBAC for operator actions (`Unblock`, `Reset`), optional firewall adapter integration, and containerized deployment.
