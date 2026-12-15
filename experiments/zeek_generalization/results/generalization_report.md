# ThreatLens Phase C Step 4 — Zeek Generalization & Ablation Study

## 1. Root-Cause Diagnosis of Baseline (14.58% Test Recall / 87.60% Somfy FPR)

1. **Destination Port Shortcut Overfitting (RF):** Baseline RF assigned `0.2561` importance to raw `dst_port`. Training malicious flows (`34-1` Mirai) concentrated on ports `6667`, `80`, `63798`; RF caught unseen `3-1` Muhstik port `59353` scans (`23,295` flows) via `dynamic` port similarity, while assigning `0.11–0.25` probability to `8-1` Hakai (port `50`) and `3-1` Muhstik port `22` scans/SSH attacks (`0.00%` recall on Hakai & Attack).
2. **Single-Flow Benign vs. Attack Overlap:** `37.2%` of benign training flows (`3,713 / 9,986`) have `conn_state = S0`. Single-flow features lack burst rate and destination fan-out context; non-causal 60s capture-time host windows separate `S0` scan bursts cleanly from normal background `S0` retries.
3. **Numeric `ip_proto` + Scaled Binary Missingness Indicators (AE):** Treating `ip_proto` as a scaled float caused `Somfy-01` ICMPv6 (`ip_proto = 58`) to produce `mean_sq_err = 30.50` against UDP/TCP-only training traffic (`0` ICMP rows in train), while unclipped z-scores on DNS/missing indicators produced `87.60%` FPR on unseen benign `Somfy-01`.

## 2. Random Forest Experiments (Validation-Selected Without Viewing Test)

- **Validation-Selected Winner (`max val FPR <= 5%`):** **`RF_7_flow_win_no_dst_port_scen_wt`**

| Experiment | Feats | Val PR-AUC | Val F1@0.5 | Val FPR@0.5 | Tuned Thr (Val) | Test Precision | Test Recall | Test F1 | Test FPR | Test FNR | Test ROC-AUC | Test PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `RF_1_flow_baseline` | 63 | 0.4780 | 17.05% | 2.25% | `0.45` | 99.96% | 14.58% | 25.45% | 0.13% | 85.42% | 0.7159 | 0.9823 |
| `RF_2_flow_no_dst_port` | 62 | 0.0404 | 3.28% | 2.29% | `0.25` | 97.62% | 97.78% | 97.70% | 55.64% | 2.22% | 0.8481 | 0.9927 |
| `RF_3_flow_no_any_port` | 60 | 0.6682 | 10.47% | 3.61% | `0.80` | 100.00% | 96.13% | 98.02% | 0.00% | 3.87% | 0.9894 | 0.9995 |
| `RF_4_flow_win_with_port` | 108 | 0.9015 | 88.89% | 0.02% | `0.50` | 99.51% | 50.62% | 67.10% | 5.84% | 49.38% | 0.8666 | 0.9930 |
| `RF_5_flow_win_no_dst_port` | 107 | 0.8754 | 88.89% | 0.02% | `0.50` | 98.68% | 66.73% | 79.62% | 20.87% | 33.27% | 0.8626 | 0.9925 |
| `RF_6_flow_win_no_any_port_reg` | 105 | 0.7437 | 36.62% | 0.95% | `0.70` | 98.65% | 83.42% | 90.40% | 26.66% | 16.58% | 0.8990 | 0.9948 |
| `RF_7_flow_win_no_dst_port_scen_wt` **(Best Val)** | 107 | 0.9337 | 55.32% | 0.43% | `0.60` | 98.75% | 63.97% | 77.65% | 18.92% | 36.03% | 0.8740 | 0.9932 |

### `RF_7_flow_win_no_dst_port_scen_wt` Unseen-Scenario Breakdown (at val threshold `0.60` AND default `0.50`)
- **Test Confusion Matrix (at val threshold `0.60`):** `TN=5,551`, `FP=1,295`, `FN=57,566`, `TP=102,223`

| Unseen Test Scenario | Thr | Benign | Malicious | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `CTU-Honeypot-Capture-7-1/Somfy-01` | 0.50 | 129 | 0 | 0.00% | N/A | N/A | 0.78% | N/A |
| `CTU-IoT-Malware-Capture-3-1` | 0.50 | 4,536 | 151,567 | 98.53% | 74.16% | 84.62% | 36.86% | 25.84% |
| `CTU-IoT-Malware-Capture-8-1` | 0.50 | 2,181 | 8,222 | 100.00% | 4.35% | 8.34% | 0.00% | 95.65% |
| `CTU-Honeypot-Capture-7-1/Somfy-01` | 0.60 (val) | 129 | 0 | 0.00% | N/A | N/A | 0.78% | N/A |
| `CTU-IoT-Malware-Capture-3-1` | 0.60 (val) | 4,536 | 151,567 | 98.75% | 67.44% | 80.15% | 28.53% | 32.56% |
| `CTU-IoT-Malware-Capture-8-1` | 0.60 (val) | 2,181 | 8,222 | N/A | 0.00% | N/A | 0.00% | 100.00% |

### `RF_7_flow_win_no_dst_port_scen_wt` Top 10 Feature Importances

| Rank | Feature | Importance |
|---:|---|---:|
| 1 | `skewed_numerics__win_mean_duration_sec` | 0.075138 |
| 2 | `bounded_numerics__ip_proto` | 0.061221 |
| 3 | `categoricals__proto_udp` | 0.052664 |
| 4 | `nullable_booleans__hist_has_syn_false` | 0.044989 |
| 5 | `nullable_booleans__hist_has_syn_true` | 0.042569 |
| 6 | `categoricals__proto_tcp` | 0.039698 |
| 7 | `skewed_numerics__orig_bytes_per_pkt` | 0.035525 |
| 8 | `bounded_numerics__win_tcp_ratio` | 0.035101 |
| 9 | `bounded_numerics__win_sf_rate` | 0.031425 |
| 10 | `nullable_booleans__hist_has_data_false` | 0.027808 |

## 3. Autoencoder Experiments (Benign-Val Calibrated Only)

- **Validation-Selected Winner (lowest Echo `5-1` FPR & highest `val` PR-AUC at `p95`):** **`AE_1_flow_baseline`**

| Experiment | Feats | Val PR-AUC | Echo 5-1 FPR (`p95`) | Val p95 Thr | Test Precision | Test Recall | Test F1 | Test FPR | Test FNR | Test ROC-AUC | Test PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `AE_1_flow_baseline` **(Best Val)** | 63 | 0.0072 | 17.10% | `0.5786` | 99.50% | 14.58% | 25.43% | 1.72% | 85.42% | 0.5089 | 0.9566 |
| `AE_2_flow_clean_prep` | 63 | 0.0069 | 17.32% | `0.2142` | 0.00% | 0.00% | 0.00% | 0.99% | 100.00% | 0.4605 | 0.9373 |
| `AE_3_flow_win_clean` | 108 | 0.0058 | 17.10% | `0.3752` | 86.89% | 3.51% | 6.75% | 12.37% | 96.49% | 0.5990 | 0.9614 |
| `AE_4_flow_no_port_win_clean` | 105 | 0.0057 | 17.10% | `0.3958` | 12.57% | 0.06% | 0.11% | 9.04% | 99.94% | 0.4930 | 0.9329 |

### `AE_1_flow_baseline` Per-Scenario Test Results (`p95 = 0.578594`)
- **Confusion Matrix (`p95`):** `TN=6,728`, `FP=118`, `FN=136,494`, `TP=23,295`

| Scenario | Benign | Malicious | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `CTU-Honeypot-Capture-7-1/Somfy-01` | 129 | 0 | 0.00% | N/A | N/A | 87.60% | N/A | N/A | N/A |
| `CTU-IoT-Malware-Capture-3-1` | 4,536 | 151,567 | 99.99% | 15.37% | 26.64% | 0.07% | 84.63% | 0.2905 | 0.9576 |
| `CTU-IoT-Malware-Capture-8-1` | 2,181 | 8,222 | 0.00% | 0.00% | 0.00% | 0.09% | 100.00% | 0.9991 | 0.9982 |

## 4. Methodological & Operational Notes

1. **Historical Capture-Time Windows:** Window experiments (`RF_4..7`, `AE_3..4`) use non-causal capture-time `ts_utc` replay (`window_time_basis='historical_capture_ts_non_causal'`) strictly for experimental comparison; live causal windows require collector `t_ingest_utc`.
2. **Validation Limitations:** `val` contains only `14` positive examples (`21-1` Torii C&C), making validation-set threshold tuning sensitive when port/attack shifts are large.
3. **Isolation Preserved:** Existing NSL-KDD models, Step 3 `ml/zeek/artifacts/`, `experiments/zeek/results/`, FastAPI, and React dashboard were not modified.
