# ThreatLens Phase 1 Task 2 — Offline KDDTest+ Model Evaluation

> **Read-Only Evaluation:** Evaluated strictly on frozen production artifacts (`ml/artifacts/model.joblib`, `autoencoder.pt`, `autoencoder_preprocessor.pkl`, `autoencoder_meta.json`) without retraining, changing thresholds (`0.210598`), splitting/refitting on `KDDTest+`, or modifying SQLite.

## 1. Dataset Integrity, Calibration Verification & Parity
- **Complete `KDDTest+` rows:** `22,544` (`Normal=9,711`, `DoS=7,460`, `Probe=2,421`, `R2L=2,885`, `U2R=67`)
- **Exact 41-feature overlap with `KDDTrain+`:** `664` rows (`2.95%`): `617` matching labels, `47` conflicting labels; non-overlapping deduplicated view = `21,880` rows.
- **AE calibration check (`6,061` held-out Normal rows from `KDDTrain+`):** `p90=0.064866`, `p95=0.119902`, `p97_5=0.210598`, `p99=0.422883`.
- **AE batch-vs-single parity:** `True` across `32` samples (`max_abs_diff=0.0`).

## 2. Random Forest Evaluation (`KDDTest+` Full View)
- **5-Class Accuracy:** `0.7457` (74.57%)
- **Binary Classifier (Attack vs Normal):** Accuracy `0.7578`, Precision `0.9662`, Recall `0.5953`, F1 `0.7367`, FPR `0.0275`, FNR `0.4047`
- **Policy Tiers:** `allowed=14,638`, `logged=697` (<0.70 conf, no alert), `flagged=1,264` (0.70–<0.95), `blocked=5,945` (>=0.95)
- **Policy Operating Points:** Alertable Recall = `54.25%` (FPR `2.54%`), Auto-Block Recall = `45.21%` (FPR `1.47%`)
- **Known vs. Unseen Subtypes (Classifier):** Known (`9,083` rows) recall = `76.52%`; Unseen 17 subtypes (`3,750` rows) recall = `18.37%`.

### Per-Class Random Forest Metrics
| Class | Precision | Recall | FNR | F1 | Support |
|---|---:|---:|---:|---:|---:|
| Normal | 0.6452 | 0.9725 | 0.0275 | 0.7757 | 9,711 |
| DoS | 0.9612 | 0.7729 | 0.2271 | 0.8568 | 7,460 |
| Probe | 0.8349 | 0.6163 | 0.3837 | 0.7091 | 2,421 |
| R2L | 0.9439 | 0.0350 | 0.9650 | 0.0675 | 2,885 |
| U2R | 0.5385 | 0.1045 | 0.8955 | 0.1750 | 67 |

### 5-Class Confusion Matrix (`Rows=True`, `Cols=Predicted`)
| True \ Pred | Normal | DoS | Probe | R2L | U2R |
|---|---:|---:|---:|---:|---:|
| **Normal** | 9,444 | 67 | 197 | 1 | 2 |
| **DoS** | 1,605 | 5,766 | 89 | 0 | 0 |
| **Probe** | 763 | 166 | 1,492 | 0 | 0 |
| **R2L** | 2,771 | 0 | 9 | 101 | 4 |
| **U2R** | 55 | 0 | 0 | 5 | 7 |

## 3. Autoencoder Threshold Comparison (`ROC-AUC=0.9702`, `PR-AUC=0.9700`)

| Percentile | Threshold | Acc | Prec | Recall | F1 | FPR | FNR | DoS Rec | Probe Rec | R2L Rec | U2R Rec | Unseen Subtype Rec |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| p90 | 0.064866 | 0.8849 | 0.9337 | 0.8588 | 0.8947 | 0.0806 | 0.1412 | 90.62% | 99.71% | 61.98% | 88.06% | 83.71% |
| p95 | 0.119902 | 0.8695 | 0.9519 | 0.8117 | 0.8762 | 0.0542 | 0.1883 | 88.83% | 97.19% | 47.90% | 80.60% | 80.00% |
| p97_5 | 0.210598 | 0.8485 | 0.9698 | 0.7574 | 0.8505 | 0.0312 | 0.2426 | 86.74% | 80.71% | 43.33% | 67.16% | 70.67% |
| p99 | 0.422883 | 0.7410 | 0.9864 | 0.5526 | 0.7083 | 0.0101 | 0.4474 | 74.84% | 45.44% | 12.72% | 61.19% | 39.41% |

## 4. Hybrid Engine Evaluation (`backend.hybrid.evaluate_hybrid`)
*Random Forest owns automatic blocking (`>= 0.95`); Autoencoder anomalies flag suspicious Normal flows without ever creating automatic blocks (`invariant verified = True` across all thresholds).*

| AE Threshold | Alert Prec | Alert Rec | Alert F1 | Alert FPR | Alert FNR | +TP vs RF Alerts | +FP vs RF Alerts | Auto-Block Rec | Auto-Block FPR | Sources (`none` / `AE` / `RF` / `Both`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| p90 (0.064866) | 0.9346 | 0.8519 | 0.8913 | 0.0788 | 0.1481 | +3,970 | +518 | 0.4521 | 0.0147 | 10,150 / 4,488 / 590 / 7,316 |
| p95 (0.119902) | 0.9499 | 0.8134 | 0.8764 | 0.0566 | 0.1866 | +3,476 | +303 | 0.4521 | 0.0147 | 10,859 / 3,779 / 743 / 7,163 |
| p97_5 (0.210598) | 0.9633 | 0.7905 | 0.8683 | 0.0399 | 0.2095 | +3,182 | +140 | 0.4521 | 0.0147 | 11,316 / 3,322 / 1,205 / 6,701 |
| p99 (0.422883) | 0.9658 | 0.6450 | 0.7734 | 0.0302 | 0.3550 | +1,315 | +46 | 0.4521 | 0.0147 | 13,277 / 1,361 / 2,078 / 5,828 |

## 5. Full vs. Deduplicated (`21,880` Rows) Sensitivity Comparison

| View | Rows | RF 5-Class Acc | RF Binary Rec / FPR | AE `p97.5` Rec / FPR | Hybrid `p97.5` Alert Rec / FPR |
|---|---:|---|---|---|---|
| **Full `KDDTest+`** | 22,544 | 0.7457 | 0.5953 / 0.0275 | 0.7574 / 0.0312 | 0.7905 / 0.0399 |
| **Deduplicated `KDDTest+`** | 21,880 | 0.7401 | 0.5793 / 0.0259 | 0.7751 / 0.0315 | 0.7836 / 0.0384 |

## 6. Definitions & Limitations
- **RF Classifier vs. Policy Alerts:** Attacks classified by Random Forest with confidence `< 0.70` are recorded as `logged` (`create_alert=False`), explaining the gap between RF classifier recall and RF alertable recall.
- **Incommensurable Scales:** RF `predict_proba` (tree vote fraction) and AE MSE reconstruction error (`>= 0`) are never summed or compared numerically; `evaluate_hybrid()` combines discrete decisions.
- **Auto-Block Safety Invariant:** Verified `hybrid_block_mask == rf_only_blocked_mask` on every row across all four thresholds (`p90`–`p99`).
