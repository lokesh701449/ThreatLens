# ThreatLens Phase C Step 3 — Zeek-Native RF & Autoencoder Evaluation Report

## 1. Experimental Setup & Isolation

- **Dataset:** IoT-23 (9 selected compact Stratosphere scenarios) (188,349 matched flows across 9 isolated captures)
- **Schema Version:** `zeek_v1` (`63` raw flow ML features -> `128` transformed RF features / `125` scaled AE features)
- **Split Strategy:** Scenario-level (`train`: 4 scenarios, `val`: 2 scenarios, `test`: 3 completely unseen scenarios including unseen malware families `Hakai` and `Muhstik` plus unseen benign `Somfy-01`).
- **NSL-KDD Isolation:** Zero modifications to NSL-KDD models, thresholds (`0.210598`), `ml/artifacts/`, FastAPI backend, dashboard, or `data/netguard.db`.
- **Host Window Availability Note:** Offline IoT-23 captures have ingestion_mode='historical_unrecorded' and lack collector t_ingest_utc timestamps; ZeekHostWindowAggregator strictly refuses historical timestamp fabrication.

## 2. Random Forest Results (`ml/zeek/artifacts/zeek_rf_model.joblib`)

| Split | Total | Benign | Malicious | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Train | 17,071 | 9,986 | 7,085 | 99.96% | 99.96% | 99.96% | 0.03% | 0.04% | 1.0000 | 1.0000 |
| Validation | 4,643 | 4,629 | 14 | 9.57% | 78.57% | 17.05% | 2.25% | 21.43% | 0.9863 | 0.4780 |
| Unseen Test (All) | 166,635 | 6,846 | 159,789 | 100.00% | 14.58% | 25.45% | 0.00% | 85.42% | 0.7159 | 0.9823 |
| Unseen Test (Non-Overlapping Vectors) | 166,635 | 6,846 | 159,789 | 100.00% | 14.58% | 25.45% | 0.00% | 85.42% | 0.7159 | 0.9823 |

- **RF Test Confusion Matrix:** `TN=6,846`, `FP=0`, `FN=136,489`, `TP=23,300`

### RF Per-Scenario Breakdown (Validation & Unseen Test)

| Scenario | Split | Benign | Malicious | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `CTU-Honeypot-Capture-5-1` | `val` | 1,357 | 0 | 0.00% | N/A | N/A | 7.66% | N/A |
| `CTU-IoT-Malware-Capture-21-1` | `val` | 3,272 | 14 | 100.00% | 78.57% | 88.00% | 0.00% | 21.43% |
| `CTU-Honeypot-Capture-7-1/Somfy-01` | `test` | 129 | 0 | N/A | N/A | N/A | 0.00% | N/A |
| `CTU-IoT-Malware-Capture-3-1` | `test` | 4,536 | 151,567 | 100.00% | 15.37% | 26.65% | 0.00% | 84.63% |
| `CTU-IoT-Malware-Capture-8-1` | `test` | 2,181 | 8,222 | N/A | 0.00% | N/A | 0.00% | 100.00% |

### Top 10 Zeek RF Feature Importances

| Rank | Feature | Importance |
|---:|---|---:|
| 1 | `bounded_numerics__dst_port` | 0.256069 |
| 2 | `categoricals__proto_tcp` | 0.073323 |
| 3 | `categoricals__proto_udp` | 0.060820 |
| 4 | `bounded_numerics__ip_proto` | 0.059072 |
| 5 | `nullable_booleans__hist_has_syn_false` | 0.059017 |
| 6 | `categoricals__dst_port_bucket_registered` | 0.051032 |
| 7 | `categoricals__dst_port_bucket_well_known` | 0.042467 |
| 8 | `skewed_numerics__orig_bytes_per_pkt` | 0.040169 |
| 9 | `categoricals__orig_port_bucket_ephemeral` | 0.024703 |
| 10 | `nullable_booleans__hist_has_data_false` | 0.023756 |

## 3. Zeek Autoencoder Results (`ml/zeek/artifacts/zeek_autoencoder.pt`)

- **Training Data:** Exclusively `8,488` benign train rows (`1,498` internal benign early-stop rows; `epochs_ran=40`).
- **Threshold Calibration:** Calibrated exclusively on `4,629` benign validation rows; selected `p95 = 0.578594` (does NOT reuse NSL-KDD threshold).
- **Primary Unseen Test Confusion Matrix (`p95`):** `TN=6,728`, `FP=118`, `FN=136,494`, `TP=23,295`

| Quantile | Threshold (MSE) | Test Precision | Test Recall | Test F1 | Test FPR | Test FNR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `p90` | `0.200415` | 98.32% | 14.58% | 25.40% | 5.80% | 85.42% | 0.5089 | 0.9566 |
| `p95` | `0.578594` | 99.50% | 14.58% | 25.43% | 1.72% | 85.42% | 0.5089 | 0.9566 |
| `p97.5` | `1.232615` | 99.70% | 14.58% | 25.44% | 1.01% | 85.42% | 0.5089 | 0.9566 |
| `p99` | `1.987855` | 99.89% | 14.58% | 25.44% | 0.38% | 85.42% | 0.5089 | 0.9566 |

- **AE Unseen Test Non-Overlapping Sensitivity (`p95`):** Precision=99.50%, Recall=14.58%, F1=25.43%, FPR=1.72%, ROC-AUC=0.5089, PR-AUC=0.9566.

### AE Per-Scenario Breakdown at Primary Threshold

| Scenario | Benign | Malicious | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `CTU-Honeypot-Capture-7-1/Somfy-01` | 129 | 0 | 0.00% | N/A | N/A | 87.60% | N/A | N/A | N/A |
| `CTU-IoT-Malware-Capture-3-1` | 4,536 | 151,567 | 99.99% | 15.37% | 26.64% | 0.07% | 84.63% | 0.2905 | 0.9576 |
| `CTU-IoT-Malware-Capture-8-1` | 2,181 | 8,222 | 0.00% | 0.00% | 0.00% | 0.09% | 100.00% | 0.9991 | 0.9982 |

## 4. Limitations & Honest Caveats

1. **Historical Telemetry Constraints:** Offline IoT-23 captures lack real collector `t_ingest_utc`, so `zeek_v1_host_window` (`60s` sliding window) features could not be populated causally without timestamp fabrication and were excluded from this offline baseline.
2. **Benchmark Scope & Generalization Caveat:** Evaluation uses 9 IoT-23 lab captures (2018-2019 IoT devices, zero QUIC/HTTP3 traffic, limited pure-benign device diversity). High benchmark scores do not claim production enterprise readiness without live site-specific Zeek validation.
3. **Prototype Status:** Models are offline artifacts under `ml/zeek/artifacts/` only; no FastAPI endpoints, React dashboard wiring, or blocking policies have been connected.
