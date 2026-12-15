# ThreatLens — Experimental `RF_4` Evaluation Report

**Selected Model (strictly on validation):** `RF4_depth16_leaf8`  
**Frozen Threshold:** `0.500` (`worst_scenario_benign_fpr <= 2%`, maximizing macro SYN + non-SYN recall on val)  
**Active Features:** `102` raw columns (`175` encoded; `11` constant/unsupported columns excluded)  
**Isolation:** Production models, NSL-KDD artifacts, `RF_3`, `RF_7`, backend, dashboard, and SQLite database were not modified.

## 1. Validation Candidate Selection & Ablation (Before Touching Test)

| Candidate | Feats | Tuned Thr | Worst Val Ben FPR | Val SYN Rec | Val Non-SYN Rec | Macro Rec | Val F1 | Val PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `RF4_depth16_leaf8` | 102 | `0.500` | 1.92% | 99.99% | 99.78% | 99.88% | 99.90% | 0.9986 |
| `RF4_depth20_leaf4` | 102 | `0.600` | 0.51% | 99.99% | 99.64% | 99.82% | 99.93% | 0.9996 |
| `RF4_depth24_leaf3` | 102 | `0.575` | 0.51% | 99.99% | 99.64% | 99.82% | 99.93% | 0.9986 |
| `RF4_flow_only_ablation` | 59 | `0.700` | 0.22% | 0.00% | 99.28% | 49.64% | 22.18% | 0.9847 |

## 2. Selected `RF_4` Overall Metrics Across Splits

| Split | Total (B / M) | TN | FP | FN | TP | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Train** | 122,949 (77,991 / 44,958) | 48,360 | 29,631 | 3,497 | 41,461 | 58.32% | 92.22% | 71.45% | 37.99% | 0.8987 | 0.8628 |
| **Validation** | 36,960 (8,356 / 28,604) | 8,311 | 45 | 10 | 28,594 | 99.84% | 99.97% | 99.90% | 0.54% | 0.9979 | 0.9986 |
| **Held-out Test (Once)** | 166,635 (6,846 / 159,789) | 4,261 | 2,585 | 4,362 | 155,427 | 98.36% | 97.27% | 97.81% | 37.76% | 0.6485 | 0.9597 |

## 3. Slice Breakdown: SYN vs Non-SYN vs Benign `S0 TCP` vs Other Benign

| Split | Malicious SYN (`s0_tcp`) Recall | Malicious Non-SYN Recall | Benign `S0 TCP` FPR | Other Benign FPR |
|---|---:|---:|---:|---:|
| **Train** | 88.59% (30,332) | 99.75% (14,626) | 67.22% (44,045) | 0.06% (33,946) |
| **Validation** | 99.99% (25,010) | 99.78% (3,594) | N/A (0) | 0.54% (8,356) |
| **Held-out Test** | 97.16% (153,820) | 99.98% (5,969) | N/A (0) | 37.76% (6,846) |

## 4. Per-Scenario Confusion Matrices

| Split | Scenario | TN | FP | FN | TP | Precision | Recall | F1 | FPR | Non-SYN Rec |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Train | `CTU-Honeypot-Capture-4-1` | 452 | 0 | 0 | 0 | N/A | N/A | N/A | 0.00% | N/A |
| Train | `CTU-IoT-Malware-Capture-1-1` | 38,376 | 29,629 | 3,408 | 34,465 | 53.77% | 91.00% | 67.60% | 43.57% | 99.74% (12,873) |
| Train | `CTU-IoT-Malware-Capture-20-1` | 3,193 | 0 | 0 | 16 | 100.00% | 100.00% | 100.00% | 0.00% | 100.00% (3) |
| Train | `CTU-IoT-Malware-Capture-34-1` | 1,923 | 0 | 89 | 6,974 | 100.00% | 98.74% | 99.37% | 0.00% | 99.89% (1,744) |
| Train | `CTU-IoT-Malware-Capture-42-1` | 4,416 | 2 | 0 | 6 | 75.00% | 100.00% | 85.71% | 0.05% | 100.00% (6) |
| Val | `CTU-Honeypot-Capture-5-1` | 1,331 | 26 | 0 | 0 | 0.00% | N/A | N/A | 1.92% | N/A |
| Val | `CTU-IoT-Malware-Capture-21-1` | 3,272 | 0 | 2 | 12 | 100.00% | 85.71% | 92.31% | 0.00% | 75.00% (4) |
| Val | `CTU-IoT-Malware-Capture-48-1` | 3,708 | 19 | 8 | 28,582 | 99.93% | 99.97% | 99.95% | 0.51% | 99.80% (3,590) |
| Test | `CTU-Honeypot-Capture-7-1/Somfy-01` | 126 | 3 | 0 | 0 | 0.00% | N/A | N/A | 2.33% | N/A |
| Test | `CTU-IoT-Malware-Capture-3-1` | 1,954 | 2,582 | 242 | 151,325 | 98.32% | 99.84% | 99.08% | 56.92% | 99.98% (5,969) |
| Test | `CTU-IoT-Malware-Capture-8-1` | 2,181 | 0 | 4,120 | 4,102 | 100.00% | 49.89% | 66.57% | 0.00% | N/A |

## 5. Held-Out Unseen Test Comparison (`RF_4` vs `RF_3` vs `RF_7` on Identical 166,635 Rows)

| Model | Tuned Thr | Test Precision | Test Recall | Test F1 | Test FPR | Malicious SYN Rec | Malicious Non-SYN Rec | Muhstik `3-1` FPR | Hakai `8-1` Rec |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `RF_3_flow_no_any_port` | `0.800` | 100.00% | 96.13% | 98.02% | 0.00% | 99.86% | 0.00% | 0.00% | 98.89% |
| `RF_7_flow_win_no_dst_port_scen_wt` | `0.600` | 98.75% | 63.97% | 77.65% | 18.92% | 66.44% | 0.40% | 28.53% | 0.00% |
| `RF4_depth16_leaf8` (**New `RF_4`**) | `0.500` | 98.36% | 97.27% | 97.81% | 37.76% | 97.16% | 99.98% | 56.92% | 49.89% |

## 6. Top 15 `RF_4` Feature Importances

| Rank | Encoded Feature | Importance |
|---:|---|---:|
| 1 | `categoricals__proto_tcp` | 0.064703 |
| 2 | `categoricals__proto_udp` | 0.051009 |
| 3 | `bounded_numerics__win_sf_rate` | 0.048802 |
| 4 | `bounded_numerics__ip_proto` | 0.045577 |
| 5 | `bounded_numerics__win_tcp_ratio` | 0.041885 |
| 6 | `nullable_booleans__hist_has_syn_false` | 0.041334 |
| 7 | `nullable_booleans__hist_has_syn_true` | 0.038993 |
| 8 | `bounded_numerics__win_udp_ratio` | 0.030961 |
| 9 | `bounded_numerics__win_failed_conn_rate` | 0.028397 |
| 10 | `skewed_numerics__orig_bytes_per_pkt` | 0.021447 |
| 11 | `bounded_numerics__win_unknown_service_ratio` | 0.020886 |
| 12 | `bounded_numerics__win_payload_missing_ratio` | 0.020679 |
| 13 | `bounded_numerics__win_duration_missing_ratio` | 0.020077 |
| 14 | `bounded_numerics__win_s0_rate` | 0.019986 |
| 15 | `bounded_numerics__win_max_same_dst_tuple_share` | 0.019123 |
