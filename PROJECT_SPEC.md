# PROJECT_SPEC.md

**Project:** AI-Driven Real-Time Network Traffic Anomaly Detection System (student prototype)
**Version:** 1.1
**People involved:** the Owner (student, final decision maker), Claude (design, code review, report), the Antigravity agent (implements and runs code on the Owner's machine)

---

## 0. How to use this file

1. Put this file in the project root folder.
2. The agent reads it fully before doing anything.
3. Work **one step at a time** (Section 9). Never jump ahead.
4. Sections 5, 6, 7 and 8 are **contracts**. They are fixed so that every piece fits together. If a contract must change, the agent stops, explains why, and waits for the Owner to approve. Then this file is updated.
5. After each step the Owner pastes the results back to Claude for review (Section 13).

---

## 1. Goal

Build a working prototype that:

1. Trains a machine learning model on the NSL-KDD dataset to classify network connections as Normal, DoS, Probe, R2L or U2R.
2. Serves predictions through a FastAPI backend that stores results in SQLite.
3. Replays dataset rows as if they were live traffic.
4. Raises alerts and automatically blocks (in a blocklist table) very-high-confidence attackers.
5. Shows everything on a live React-based cybersecurity dashboard.

Deadline: **Tuesday, 8 December 2026**. Target plan: Friday = Steps 0-1, Saturday = Steps 2-3, Sunday = Steps 4-5, Monday = Steps 6-7, Tuesday = report and slides.

---

## 2. Scope and honest limits

### In scope
- NSL-KDD dataset, Random Forest model, FastAPI, SQLite (Python built-in `sqlite3`), React dashboard.
- React + TypeScript + Vite frontend with a dark SOC-style interface.
- Recharts for dashboard visualizations and custom CSS for styling.
- Replay of dataset rows as a "live" stream, with simulated IP addresses.
- Blocking is simulated by a database table. Nothing touches the real firewall or network.

### Not in scope (mention as future work in the report)
- Live packet capture and real flow extraction (Scapy, CICFlowMeter).
- Kafka or Redis streaming, Docker/Kubernetes, authentication.
- Deep learning models (LSTM, Autoencoder).

### Honesty notes (must be repeated in the final report)
- NSL-KDD rows are **pre-computed connection records**, not raw packets. This prototype replaces the "packet capture + feature extraction" layers with replaying these records.
- NSL-KDD contains **no IP addresses**. IPs are simulated by the replay script.
- NSL-KDD is an older benchmark. Accuracy on it does not guarantee the same accuracy on modern live traffic.
- Results must be measured on `KDDTest+` (which contains attack types not present in training). Do not tune the model against the test set to make numbers look better.

---

## 3. Rules for the agent

1. Read this whole file before writing code. Then implement **only the step the Owner names**.
2. Before writing code for a step, show a short plan (files to create, what each does). Proceed without waiting for approval, unless the plan conflicts with this spec. In that case stop and ask the Owner.
3. Keep the code **simple and well commented**. The Owner is a student who must explain every file in a viva. Prefer clear code over clever code.
4. After implementing, **run the verification commands** for that step and show the real output. Do not claim success without showing output.
5. If something fails, show the full error, explain the cause in plain language, then fix it.
6. Do not change any contract (Sections 5-8) without Owner approval.
7. Ask before installing anything not listed in `requirements.txt`.
8. Do **not** run network scans or attack tools. Do **not** modify the operating system firewall. "Blocking" only writes to the `blocklist` table.
9. Do not delete or overwrite the `data/` folder. Do not commit data files or the `.venv` folder to git.
10. Use fixed random seeds (`random_state=42`) so results are repeatable.
11. At the end of each step, give a 5-line summary: what was built, how to run it, what was verified, known limits, what comes next. Then stop.

---

## 4. Architecture and folder structure

```
Replay script  -->  FastAPI backend  -->  Model (loaded once)
 (simulator)         POST /predict         Random Forest pipeline
                          |
                          +--> policy (Normal / log / flag / block)
                          +--> SQLite: flows, alerts, blocklist
                          +--> REST API
                                    |
                              React dashboard
                              (polls every 2 seconds)
```

Project layout (create exactly this):

```
network-anomaly-detection/
|-- PROJECT_SPEC.md
|-- README.md
|-- requirements.txt
|-- .gitignore
|-- data/                      # KDDTrain+.txt, KDDTest+.txt, netguard.db (not committed)
|-- ml/
|   |-- __init__.py
|   |-- schema.py              # column names, categorical columns, attack -> class map
|   |-- train.py               # preprocessing + training + evaluation + saving
|   `-- artifacts/             # model.joblib, metrics.json, confusion_matrix.png, feature_importance.png
|-- backend/
|   |-- __init__.py
|   |-- main.py                # FastAPI app and endpoints
|   |-- db.py                  # sqlite3 helpers and table creation
|   |-- policy.py              # decide(label, confidence) -> action, severity
|   `-- schemas.py             # Pydantic request/response models
|-- simulator/
|   |-- __init__.py
|   `-- replay.py              # streams dataset rows to the API
|-- dashboard/
|   |-- package.json
|   |-- index.html
|   |-- vite.config.ts
|   |-- tsconfig.json
|   `-- src/
|       |-- main.tsx
|       |-- App.tsx
|       |-- api/
|       |   |-- client.ts
|       |   `-- types.ts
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
    |-- test_policy.py
    `-- test_api.py
```

Always run commands from the **project root** using module style, for example `python -m ml.train`. Imports use `from ml.schema import ...` and `from backend.policy import ...`.

---

## 5. Data and model contract

### 5.1 Files
Place these two files in `data/`:
- `KDDTrain+.txt` (expected **125,973** rows)
- `KDDTest+.txt` (expected **22,544** rows)

Both are comma-separated, **no header**, **43 columns**: the 41 features below, then `label`, then `difficulty` (drop `difficulty`).

Where to get them: search for "NSL-KDD dataset" (the Canadian Institute for Cybersecurity page at the University of New Brunswick, or Kaggle). If the agent can browse, it may download them. If the row counts differ from the above, stop and tell the Owner.

### 5.2 The 41 feature columns (in file order)

```python
FEATURES = [
 "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
 "wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
 "root_shell","su_attempted","num_root","num_file_creations","num_shells",
 "num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
 "srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
 "same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count",
 "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
 "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
 "dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]   # all others are numeric
```

### 5.3 Label mapping (attack name -> class)
Final classes (exact spelling): `Normal`, `DoS`, `Probe`, `R2L`, `U2R`.

| Class | Attack names in the files |
|---|---|
| Normal | normal |
| DoS | back, land, neptune, pod, smurf, teardrop, apache2, mailbomb, processtable, udpstorm, worm |
| Probe | ipsweep, nmap, portsweep, satan, mscan, saint |
| R2L | ftp_write, guess_passwd, imap, multihop, phf, spy, warezclient, warezmaster, httptunnel, named, sendmail, snmpgetattack, snmpguess, xlock, xsnoop |
| U2R | buffer_overflow, loadmodule, perl, rootkit, ps, sqlattack, xterm |

If an attack name is found that is not in this table, **raise an error that lists the unknown names**. Never silently drop or guess.

### 5.4 Preprocessing and model
- One scikit-learn `Pipeline`: `ColumnTransformer` (OneHotEncoder with `handle_unknown="ignore"` for the 3 categorical columns, numeric columns passed through) followed by `RandomForestClassifier`.
- `RandomForestClassifier(n_estimators=150, class_weight="balanced", n_jobs=-1, random_state=42)`.
- The saved pipeline must accept a **pandas DataFrame with the 41 raw feature columns** and return `predict_proba`. The backend must not need any separate preprocessing code.
- Hold out 10% of the training data (stratified) as a validation set. Use it for any decision about thresholds or hyperparameters. **Never** use `KDDTest+` for tuning.

### 5.5 Outputs of `python -m ml.train`
Saved in `ml/artifacts/`:
- `model.joblib` (the full pipeline)
- `metrics.json` with: dataset sizes; 5-class accuracy; per-class precision, recall, F1; **binary** metrics (positive = any attack): accuracy, precision, recall, F1; **false positive rate** (Normal flagged as attack); confusion matrix; average prediction latency per record in ms; library versions (python, scikit-learn, pandas)
- `confusion_matrix.png`
- `feature_importance.png` (top 15 features)

Also print a readable summary to the terminal.

Expected behaviour (not a pass/fail gate): results on `KDDTest+` are noticeably lower than on a random split of the training data, and R2L and U2R recall will be low. This is normal for NSL-KDD. Report it honestly.

---

## 6. Backend contract

Run: `uvicorn backend.main:app --reload --port 8000`. API docs at `http://127.0.0.1:8000/docs`.

The model is loaded **once at startup**, never per request.

### 6.1 Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | `{"status":"ok","model_loaded":true}` |
| POST | `/predict` | Classify one flow, apply policy, store, return result |
| GET | `/alerts?limit=50&attack_type=` | Newest first. `limit` default 50, `attack_type` optional filter |
| GET | `/stats` | Numbers for the dashboard (6.4) |
| GET | `/blocklist` | Active blocks |
| POST | `/blocklist` | Manual block. Body: `{"ip":"...","reason":"...","minutes":15}` |
| DELETE | `/blocklist/{ip}` | Unblock (sets `active=0`) |
| POST | `/reset` | Clear flows, alerts and blocklist (demo convenience) |
| WS | `/ws/alerts` | **Stretch (Step 6).** Pushes each new alert as JSON |

### 6.2 `POST /predict`

Request:
```json
{
  "src_ip": "203.0.113.10",
  "dst_ip": "10.0.1.10",
  "features": { "duration": 0, "protocol_type": "tcp", "service": "http", "...": "all 41 features" }
}
```
All 41 features are required. A missing feature returns HTTP 422. Unknown categorical values are allowed (handled by the encoder).

Response:
```json
{
  "flow_id": 123,
  "timestamp": "2026-12-05T10:15:30Z",
  "label": "DoS",
  "is_attack": true,
  "confidence": 0.97,
  "action": "blocked",
  "latency_ms": 4.2
}
```
`action` is one of: `allowed`, `logged`, `flagged`, `blocked`, `dropped_blocked_ip`.

Flow of logic:
1. If `src_ip` is **actively blocked**, skip the model, store the flow with `action="dropped_blocked_ip"` (label and confidence null) and return it.
2. Otherwise run the model: `label` = highest-probability class, `confidence` = its probability.
3. Apply the policy (6.3), store the flow, create an alert and/or a block as required, return the result.

### 6.3 Policy (`backend/policy.py`)

A pure function, easy to test: `decide(label, confidence) -> (action, severity)`.

| Condition | Action | Notes |
|---|---|---|
| label is `Normal` | `allowed` | no alert |
| attack and confidence >= `BLOCK_THRESHOLD` (0.95) | `blocked` | create alert and a temporary block |
| attack and `FLAG_THRESHOLD` (0.70) <= confidence < 0.95 | `flagged` | create alert, no block |
| attack and confidence < 0.70 | `logged` | stored only, no alert |

Severity by class: `DoS` = high, `Probe` = medium, `R2L` = high, `U2R` = critical.

Blocks last `BLOCK_MINUTES` (default 15) and expire automatically. Expiry is checked when reading (active means `active = 1` and `expires_at > now`). If the IP is already actively blocked, do not create a duplicate block.

### 6.4 `GET /stats` response

```json
{
  "total_flows": 0,
  "total_attacks": 0,
  "dropped_by_blocklist": 0,
  "active_blocks": 0,
  "attacks_by_type": {"DoS": 0, "Probe": 0, "R2L": 0, "U2R": 0},
  "flows_per_minute": [{"minute": "10:15", "normal": 0, "attack": 0}],
  "top_source_ips": [{"ip": "203.0.113.10", "count": 0}],
  "avg_latency_ms": 0.0
}
```
`flows_per_minute` covers the last 30 minutes. `top_source_ips` counts attack flows only, top 5.

### 6.5 Database (`sqlite3` standard library, no ORM)
File: `data/netguard.db`. Create tables on startup if missing. Store timestamps as UTC ISO-8601 text. Use a new connection per request (or a small helper), WAL mode, and a timeout so concurrent requests do not fail.

```sql
flows(id INTEGER PRIMARY KEY, ts TEXT, src_ip TEXT, dst_ip TEXT,
      protocol_type TEXT, service TEXT, label TEXT, confidence REAL,
      action TEXT, latency_ms REAL)

alerts(id INTEGER PRIMARY KEY, flow_id INTEGER, ts TEXT, src_ip TEXT,
       attack_type TEXT, confidence REAL, severity TEXT, status TEXT DEFAULT 'new')

blocklist(id INTEGER PRIMARY KEY, ip TEXT, reason TEXT, blocked_at TEXT,
          expires_at TEXT, blocked_by TEXT, active INTEGER DEFAULT 1)
```
`blocked_by` is `auto` or `admin`. Add indexes on `flows.ts`, `flows.src_ip`, `alerts.ts`, `blocklist.ip`.

### 6.6 Configuration (environment variables with defaults)

| Variable | Default |
|---|---|
| `DB_PATH` | `data/netguard.db` |
| `MODEL_PATH` | `ml/artifacts/model.joblib` |
| `BLOCK_THRESHOLD` | `0.95` |
| `FLAG_THRESHOLD` | `0.70` |
| `BLOCK_MINUTES` | `15` |
| `API_URL` (replay) | `http://127.0.0.1:8000` |

---

## 7. Replay simulator contract (`simulator/replay.py`)

Run: `python -m simulator.replay --scenario demo`

Options:
- `--file data/KDDTest+.txt` (default)
- `--scenario demo | normal-only | attack-only | mixed` (default `mixed`)
- `--rate` rows per second (default 5)
- `--limit` maximum number of rows (default: no limit)

Behaviour:
- Reads the file, applies the same column names and label mapping as `ml/schema.py` (import it, do not duplicate it).
- **Simulated IPs:** Normal rows use a random source from `10.0.0.2`-`10.0.0.60`. Attack rows use a random source from a pool of 5 attacker IPs: `203.0.113.10`-`203.0.113.14` (a reserved documentation range). Destination is always `10.0.1.10`.
- Scenarios:
  - `demo`: 20 s Normal-only at 5 rows/s, then 15 s DoS-only at 15 rows/s, then 20 s mixed at 5 rows/s.
  - `normal-only`, `attack-only`, `mixed`: self-explanatory. `mixed` keeps the file's natural ratio.
- Sends each row to `POST /predict` using one reused `requests.Session`.
- Prints a running summary every 5 seconds (rows sent, counts per action, current active blocks).
- If the API is unreachable, print a clear message and retry a few times, then exit.
- Never send the true label to the API. The label is used only to pick a source IP pool and for the final comparison printout.

---

## 8. Dashboard contract (React + TypeScript + Vite)

Frontend location: `dashboard/`

Run from the `dashboard/` directory:

`npm run dev`

The dashboard uses React, TypeScript, Vite, Recharts, Lucide React, and custom CSS.

Use a dark SOC-style cybersecurity interface. The layout must be responsive and readable.

### 8.1 API communication

- All dashboard data must come from the existing FastAPI REST API.
- Never read `data/netguard.db` directly from the frontend.
- Poll the API every 2 seconds.
- Use the Vite development proxy to forward `/api` requests to `http://127.0.0.1:8000`.
- Rewrite the `/api` prefix so that `/api/health` reaches the existing `/health` endpoint.
- Use the existing API endpoints. Do not change backend contracts.
- Display API connection status and handle API errors gracefully.

### 8.2 Dashboard layout

1. Header: ThreatLens title, API connection status, and model status.
2. KPI cards: total flows, attacks detected, active blocks, flows dropped by blocklist, and average latency (ms).
3. Line chart: flows per minute, normal vs attack.
4. Bar chart: attacks by type (DoS, Probe, R2L, U2R).
5. Table: latest 20 alerts (time, source IP, type, confidence, severity, status).
6. Table: top suspicious IPs.
7. Table: active blocklist with an Unblock button per row. Unblock calls the existing `DELETE /blocklist/{ip}` endpoint.
8. Reset demo data control: calls the existing `POST /reset` endpoint.
9. Display a note explaining that blocking is simulated and does not modify the operating system firewall.

### 8.3 Data and interaction rules

- Use `GET /health` for API and model status.
- Use `GET /stats` for KPI cards and chart data.
- Use `GET /alerts?limit=20` for recent alerts.
- Use `GET /blocklist` for active blocks.
- Use the existing response fields defined in Section 6.
- Refresh dashboard data every 2 seconds.
- Unblock and Reset must call the actual API and refresh the affected dashboard data after success.
- Show clear success and error feedback for user actions.
- Do not invent or calculate backend metrics that are not supported by API responses.

### 8.4 Styling

- Dark navy/charcoal background.
- Clear contrast and readable typography.
- Consistent severity indicators for alerts.
- Distinct visual treatment for Normal, Attack, Flagged, and Blocked states.
- Responsive layout for desktop and smaller screens.
- Avoid unnecessary animations and visual clutter.

---

## 9. Build steps

For every step the Owner uses this prompt (replace N):

> Read PROJECT_SPEC.md fully. Implement ONLY Step N from Section 9. Follow the rules in Section 3. First show me a short plan. When finished, run the verification commands, show the real output, give the 5-line summary, then stop and wait.

### Step 0 - Setup (Friday)
Create the folder structure, `.gitignore`, `requirements.txt`, virtual environment, install dependencies, and get the two data files.

`requirements.txt` (use the latest compatible versions):
```
fastapi
uvicorn[standard]
pandas
numpy
scikit-learn
joblib
matplotlib
requests
pytest
httpx
```
**Done when:** `python -c "import fastapi, sklearn, pandas, requests"` runs without error, and both data files exist with the expected row counts (125,973 and 22,544).

### Step 1 - Data and model (Friday)
Create `ml/schema.py` and `ml/train.py` as described in Section 5.
**Done when:** `python -m ml.train` finishes in a reasonable time (a few minutes at most), prints a summary, and creates all four files in `ml/artifacts/`. The agent also shows the binary recall, binary precision, false positive rate, and per-class recall.

### Step 2 - Policy (Saturday)
Create `backend/policy.py` and `tests/test_policy.py`.
**Done when:** `pytest tests/test_policy.py` passes, including the exact boundary values 0.95, 0.949, 0.70 and 0.699, and the `Normal` case.

### Step 3 - Backend (Saturday)
Create `backend/schemas.py`, `backend/db.py`, `backend/main.py`, and `tests/test_api.py` (use a temporary database through `DB_PATH`; skip with a clear message if the model file is missing).
**Done when:**
- `uvicorn backend.main:app --port 8000` starts and `/health` returns `model_loaded: true`.
- In `/docs`, a sample Normal record and a sample DoS record (taken from `KDDTest+`, saved in `tests/sample_records.json`) return sensible results.
- A very-high-confidence attack creates an alert and a block, and a second request from the same IP returns `dropped_blocked_ip`.
- `DELETE /blocklist/{ip}` unblocks it. `POST /reset` clears everything.
- `pytest` passes.

### Step 4 - Replay (Sunday)
Create `simulator/replay.py`.
**Done when:** with the API running, `python -m simulator.replay --scenario demo` runs to the end, shows its summary lines, and afterwards `/alerts` and `/blocklist` contain entries and `/stats` shows `dropped_by_blocklist` greater than 0.

### Step 5 - React Dashboard (Sunday)

Create the React + TypeScript + Vite frontend inside `dashboard/`.

Use the approved stack:
- React
- TypeScript
- Vite
- Recharts
- Lucide React
- Custom CSS

Use the Vite development proxy to connect to the existing FastAPI backend.

Create the files and components specified in Section 4.

Do not modify the existing ML model, policy, database schema, simulator, or backend API contracts.

Install only the frontend dependencies required by this specification.

**Done when:**
- `npm run dev` starts the frontend successfully.
- The dashboard opens in the browser.
- API connection and model status are displayed.
- Dashboard data refreshes every 2 seconds.
- During demo replay, traffic charts update and the DoS burst is visible.
- Attack alerts and active blocklist entries appear.
- Unblock calls the existing DELETE endpoint and works.
- Reset calls the existing POST endpoint and works.
- API errors are displayed gracefully.
- The agent opens the dashboard in the browser and takes screenshots as proof.

### Step 6 - Stretch, only if Steps 0-5 are complete (Monday)
Pick in this order:
1. Safety test: replay `normal-only` for at least 500 rows and report how many were wrongly flagged or blocked. If blocks happen, raise `BLOCK_THRESHOLD` (decided on validation data, not on the test set) and re-run.
2. WebSocket `/ws/alerts` with a small test client.
3. A short README with run instructions and screenshots.
4. Unseen-attack experiment: retrain with one attack type removed from training, and report how it is classified on `KDDTest+`.
5. Optional second model for comparison (for example gradient boosting).

### Step 7 - Demo and report numbers (Monday)
Write `README.md` and a 3-minute demo script. Collect for the report: `metrics.json` values, confusion matrix image, feature importance image, dashboard screenshots (normal, under attack, after blocking), and the false-positive test result.

---

## 10. Final checklist before Tuesday

- [ ] `python -m ml.train` works from a clean checkout and metrics are saved
- [ ] API starts, `/docs` works, all endpoints behave as in Section 6
- [ ] Demo replay produces alerts, blocks and dropped flows
- [ ] React dashboard starts successfully and updates live
- [ ] Traffic charts show demo replay activity
- [ ] Unblock and Reset work through the existing API
- [ ] Dashboard screenshots are saved for the report
- [ ] `pytest` passes
- [ ] README explains how to run everything in under 10 commands
- [ ] Report states the honesty notes from Section 2
- [ ] Demo recorded as a backup video
- [ ] Owner can explain every file, the policy thresholds, and why Random Forest

---

## 11. Setup commands

Run from the project root. Needs Python 3.10 or newer and Node.js with npm for the React frontend.

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell)**
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
If PowerShell blocks the activation script, run: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

**Run everything (three terminals, venv activated in each)**
```
python -m ml.train                              # once
uvicorn backend.main:app --reload --port 8000   # terminal 1
cd dashboard && npm run dev                    # terminal 2
python -m simulator.replay --scenario demo      # terminal 3 (from project root)
```

---

## 12. Quick troubleshooting

- `ModuleNotFoundError: ml` or `backend`: run from the project root, make sure each package folder has an `__init__.py`, and use `python -m ...`.
- Port 8000 already in use: stop the old server, or use `--port 8001` and set `API_URL`.
- Model fails to load after a library upgrade: retrain with `python -m ml.train` in the same virtual environment.
- PowerShell `curl` behaves differently: use the `/docs` page or `Invoke-RestMethod`.
- Unknown attack name error in training: add it to the mapping in Section 5.3 **only after** the Owner confirms the class.
- Dashboard not refreshing: check that FastAPI is running on port 8000, the Vite proxy is configured correctly, and the browser console has no errors.
- Frontend dependencies missing: run `npm install` from the dashboard directory.
- Frontend development server not starting: check the installed Node.js and npm versions.

---

## 13. What the Owner brings back to Claude after each step

1. The exact command that was run and its full output.
2. Any error message, in full.
3. The agent's 5-line summary and plan.
4. For Steps 1 and 3: the metrics and API responses.
5. For Step 5: provide the frontend terminal output, browser screenshots, API responses, and any errors encountered.

Claude reviews them, checks them against this spec, and gives the next instruction.
