# ThreatLens Architecture

ThreatLens uses a two-stage hybrid machine learning pipeline inside a FastAPI service, backed by SQLite (WAL mode) and a polling React SOC dashboard.

## End-to-End Detection & Data Flow

```mermaid
flowchart TD
    Sim["Traffic Simulator (simulator/replay.py) or API Client"] -->|"POST /predict (src_ip, dst_ip, 41 NSL-KDD features)"| Ing["FastAPI Ingestion (backend/main.py)"]
    Ing --> Val["Pydantic Schema Validation (FlowFeatures: 41 required fields)"]
    Val -->|"Missing or invalid field"| Err422["HTTP 422 Validation Error"]
    Val --> BlockPre{"Active Block in SQLite? (is_ip_blocked)"}

    BlockPre -->|"Yes: skip ML inference"| Drop["Action: dropped_blocked_ip (label=null, anomaly_score=null)"]
    BlockPre -->|"No"| Prep["Build 41-Column DataFrame (ml.schema.FEATURES)"]

    Prep --> RF["Primary Classifier: Random Forest (ml/artifacts/model.joblib)"]
    Prep --> AE["Secondary Detector: Deep Autoencoder (ml/artifacts/autoencoder.pt + autoencoder_preprocessor.pkl)"]

    RF -->|"predicted_class + confidence"| Pol["RF Confidence Policy (backend/policy.py: BLOCK >= 0.95, FLAG >= 0.70)"]
    AE -->|"MSE vs p97.5 threshold (0.210598), fail-open if unavailable"| Hyb["Hybrid Decision Engine (backend/hybrid.py: evaluate_hybrid)"]
    Pol -->|"rf_action + severity"| Hyb

    Hyb -->|"RF Normal + AE Normal"| Allow["Action: allowed (Normal, no alert)"]
    Hyb -->|"RF Normal + AE Anomalous"| FlagAE["Action: flagged (Suspicious Anomaly, severity=medium, never auto-blocks)"]
    Hyb -->|"RF Attack + any AE (conf < 0.70)"| LogOnly["Action: logged (Attack detected, no alert)"]
    Hyb -->|"RF Attack + any AE (0.70 <= conf < 0.95)"| FlagRF["Action: flagged (Alert created, source = Random Forest or Both)"]
    Hyb -->|"RF Attack + any AE (conf >= 0.95)"| BlockRF["Action: blocked (Alert + 15-min simulated block in SQLite)"]

    Drop --> DB[("SQLite Database (data/netguard.db, WAL Mode: flows, alerts, blocklist)")]
    Allow --> DB
    FlagAE --> DB
    LogOnly --> DB
    FlagRF --> DB
    BlockRF --> DB

    DB -->|"GET /health, /hybrid-status, /stats, /alerts, /blocklist"| Proxy["Vite Dev Proxy (/api -> 127.0.0.1:8000)"]
    Proxy -->|"2-second polling"| UI["React SOC Dashboard (Overview, Traffic Monitor, Alerts, Analysis, Blocklist, Settings)"]
    UI -->|"DELETE /blocklist/{ip} or POST /reset"| Ing
```

## Key Architectural Decisions (Interview Summary)

1. **Primary Classifier + Secondary Anomaly Signal (Separation of Concerns)**
   - **Random Forest (`ml/artifacts/model.joblib`)** remains the primary 5-class classifier (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) and owns all automatic blocking decisions via `backend/policy.py` (`BLOCK_THRESHOLD = 0.95`, `FLAG_THRESHOLD = 0.70`).
   - **Deep Autoencoder (`ml/artifacts/autoencoder.pt`)** is trained strictly on `Normal` traffic (`KDDTrain+.txt`) to learn the benign traffic manifold and compute per-flow MSE reconstruction error against a frozen calibration threshold (`p97.5 = 0.210598`).
   - **Why both?** Supervised trees achieve near-zero false positives on known attack types (`0.06%` validation FPR) but miss unseen attack subtypes. The Autoencoder surfaces out-of-distribution connections (`Suspicious Anomaly`) even when the Random Forest predicts `Normal`, while strict policy guardrails ensure the Autoencoder **never** triggers automatic IP blocking on its own and **never** lowers the `0.95` blocking bar.

2. **Pre-Inference Blocklist Short-Circuit**
   - Incoming `POST /predict` requests first check `blocklist` (`active = 1` and `expires_at > now` in UTC). Actively blocked source IPs skip both ML models immediately (`action = "dropped_blocked_ip"`), conserving compute and recording blocked-flow volume separately from classified attacks.

3. **Fail-Open Secondary Detector & Safe Persistence**
   - Both models load once during FastAPI `lifespan` startup.
   - If the Autoencoder artifact is missing or throws an inference error, `POST /predict` logs the unavailability inside `detection_reason` and falls back cleanly to Random Forest classification.
   - `init_db()` migrates legacy SQLite schemas via `ALTER TABLE ... ADD COLUMN` without dropping historical rows.

4. **Frontend–Backend Contract Separation**
   - `GET /health` and `GET /stats` retain stable core telemetry contracts (`total_flows`, `total_attacks`, `attacks_by_type`, `flows_per_minute`, `top_source_ips`, `avg_latency_ms`), where `total_attacks` strictly counts Random Forest attack classifications.
   - `GET /hybrid-status` and extended `GET /alerts` fields (`anomaly_score`, `detection_source`, `detection_status`, `detection_reason`) expose Autoencoder readiness and clearly separate RF-confirmed attacks (`Random Forest`, `Both`) from unusual-but-unconfirmed anomalies (`Autoencoder`).
