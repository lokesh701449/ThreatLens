# ThreatLens — Phase 2.2: Deep Autoencoder Research Report

## 1. Objective & Strict Isolation

This report documents an isolated unsupervised Deep Autoencoder experiment investigating whether a model trained strictly on **Normal** network connections from `KDDTrain+.txt` can detect anomalous connections—including previously unseen attack subtypes—without modifying the production ThreatLens pipeline.

**Isolation Guarantees:**
- `KDDTest+.txt` was **never loaded or evaluated** during training, early stopping, threshold calibration, or final validation.
- No production ML files (`ml/schema.py`, `ml/train.py`, `ml/artifacts/model.joblib`), backend files, simulator files, frontend files, SQLite database (`data/netguard.db`), `requirements.txt`, or Git history were modified.
- Note on scope: The Autoencoder outputs a scalar MSE reconstruction error and performs **binary anomaly detection** (`Normal` vs. `Anomaly`). It does not classify attack categories (`DoS`, `Probe`, `R2L`, `U2R`); per-class metrics below measure the fraction of each true attack category flagged above the anomaly threshold.

---

## 2. Methodology: Normal-Only Split, Preprocessing & Architecture

### 2.1 Three-Way Normal-Only Split & Threshold Freezing

Each of the three Phase 2.1 validation tracks (`iid_stratified`, `subtype_option_a`, `subtype_option_b`) starts with `60,608` Normal records in its training split (`X_tr`), while keeping its respective validation set (`X_va`) completely untouched until final evaluation:

- **Fit subset (`80%`, `48,486` Normal rows):** Fits all preprocessing transformers and updates Autoencoder weights via backpropagation.
- **Early-stopping subset (`10%`, `6,061` Normal rows):** Monitors reconstruction MSE on unseen Normal traffic (`patience=8`, `min_delta=1e-05`) and restores the best checkpoint.
- **Threshold-calibration subset (`10%`, `6,061` Normal rows):** Computes and **freezes** the 95th (`p95`), 97.5th (`p97.5`), and 99th (`p99`) percentile Normal reconstruction-error thresholds before any validation rows are scored.

*(Note: `subtype_option_a` and `subtype_option_b` share the exact same `60,608` Normal training split and differ only in which held-out `R2L` subtypes appear in their validation sets; consequently, both tracks yield identical trained Autoencoders, `best_epoch=51`, and identical frozen thresholds.)*

### 2.2 Feature Preprocessing

Fitted exclusively on the `48,486`-row Normal fit subset (`RANDOM_STATE = 42`):
- **Categorical (3):** `protocol_type`, `service`, `flag` encoded via `OneHotEncoder(handle_unknown="ignore", sparse_output=False)`.
- **Log-scaled numeric (16):** `duration`, `src_bytes`, `dst_bytes`, `wrong_fragment`, `urgent`, `hot`, `num_failed_logins`, `num_compromised`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `count`, `srv_count`, `dst_host_count`, `dst_host_srv_count` clamped at `>= 0` (`safe_log1p`) followed by `StandardScaler()`.
- **Linear numeric (22):** Remaining 22 numeric features scaled with `StandardScaler()`.
- **Resulting input dimension `D`:** `76` (`iid_stratified`), `77` (`subtype_option_a` and `subtype_option_b`).

### 2.3 Model Architecture & Hyperparameters

- **Type:** Symmetric MLP Autoencoder (`PyTorch 2.15.0`, `CPU`, `Python 3.14.5`)
- **Encoder:** `Linear(D, 64) -> ReLU -> Dropout(0.1) -> Linear(64, 32) -> ReLU -> Dropout(0.1) -> Linear(32, 12) -> ReLU`
- **Decoder:** `Linear(12, 32) -> ReLU -> Linear(32, 64) -> ReLU -> Linear(64, D)`
- **Training:** `MSELoss`, `Adam(lr=0.001, weight_decay=1e-05)`, `batch_size=256`, `max_epochs=60`, `early_stopping_patience=8`, `early_stopping_min_delta=1e-05`.

---

## 3. Training Summary & Frozen Thresholds

| Track | Input Dim | Epochs Ran (Best) | Train Time (s) | Best ES Normal MSE | Final Train MSE | Frozen `p95` | Frozen `p97.5` | Frozen `p99` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `iid_stratified` | 76 | 60 (59) | 19.23 | 0.044080 | 0.050607 | 0.119902 | 0.210598 | 0.422883 |
| `subtype_option_a` | 77 | 59 (51) | 25.17 | 0.033342 | 0.046995 | 0.114211 | 0.192810 | 0.351070 |
| `subtype_option_b` | 77 | 59 (51) | 17.16 | 0.033342 | 0.046995 | 0.114211 | 0.192810 | 0.351070 |

**Inference Latency:**
- `iid_stratified`: `5.7664 ms` single-row / `0.0004 ms` per row batched
- `subtype_option_a`: `3.9575 ms` single-row / `0.0004 ms` per row batched
- `subtype_option_b`: `3.8314 ms` single-row / `0.0004 ms` per row batched

---

## 4. Validation Results by Track

### 4.1 Threshold-Free Ranking & Binary Threshold Sweep

| Track | Val Rows (Norm / Atk) | ROC-AUC | PR-AUC | Threshold | Acc | Prec | Recall | F1 | Val FPR | TP / FP / TN / FN |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---|
| `iid_stratified` | 12,598 (6,735 / 5,863) | 0.9836 | 0.9642 | `p95` | 0.9386 | 0.9434 | 0.9236 | 0.9334 | 0.0483 | 5415 / 325 / 6410 / 448 |
| | | | | `p97.5` | 0.9100 | 0.9666 | 0.8354 | 0.8962 | 0.0251 | 4898 / 169 / 6566 / 965 |
| | | | | `p99` | 0.8942 | 0.9848 | 0.7848 | 0.8735 | 0.0105 | 4601 / 71 / 6664 / 1262 |
| `subtype_option_a` | 10,381 (6,735 / 3,646) | 0.9683 | 0.9161 | `p95` | 0.8874 | 0.8884 | 0.7770 | 0.8290 | 0.0529 | 2833 / 356 / 6379 / 813 |
| | | | | `p97.5` | 0.8871 | 0.9371 | 0.7274 | 0.8190 | 0.0264 | 2652 / 178 / 6557 / 994 |
| | | | | `p99` | 0.7744 | 0.9405 | 0.3818 | 0.5431 | 0.0131 | 1392 / 88 / 6647 / 2254 |
| `subtype_option_b` | 11,180 (6,735 / 4,445) | 0.9534 | 0.9028 | `p95` | 0.8259 | 0.8891 | 0.6421 | 0.7457 | 0.0529 | 2854 / 356 / 6379 / 1591 |
| | | | | `p97.5` | 0.8249 | 0.9374 | 0.5996 | 0.7313 | 0.0264 | 2665 / 178 / 6557 / 1780 |
| | | | | `p99` | 0.7185 | 0.9403 | 0.3118 | 0.4683 | 0.0131 | 1386 / 88 / 6647 / 3059 |

### 4.2 Per-Class Attack Detection Recall (Binary Anomaly Flag Rate)

| Track | Threshold | DoS Recall | Probe Recall | R2L Recall | U2R Recall |
|---|---|---:|---:|---:|---:|
| `iid_stratified` | `p95` | 93.66% (4302/4593) | 91.85% (1071/1166) | 37.37% (37/99) | 100.00% (5/5) |
| (`DoS=4593, Probe=1166, R2L=99, U2R=5`) | `p97.5` | 92.84% | 51.72% | 27.27% | 80.00% |
| | `p99` | 90.35% | 36.62% | 20.20% | 80.00% |
| `subtype_option_a` | `p95` | 73.74% (1511/2049) | 81.78% (1221/1493) | 98.90% (90/91) | 84.62% (11/13) |
| (`DoS=2049, Probe=1493, R2L=91, U2R=13`) | `p97.5` | 65.54% | 81.18% | 96.70% (88/91) | 69.23% (9/13) |
| | `p99` | 51.05% | 18.15% | 75.82% | 46.15% |
| `subtype_option_b` | `p95` | 73.74% (1511/2049) | 81.78% (1221/1493) | 12.47% (111/890) | 84.62% (11/13) |
| (`DoS=2049, Probe=1493, R2L=890, U2R=13`) | `p97.5` | 65.54% | 81.18% | 11.35% (101/890) | 69.23% |
| | `p99` | 51.05% | 18.15% | 7.08% (63/890) | 46.15% |

---

## 5. Reconstruction Error Distributions

| Track | Class | Mean MSE | Median MSE | 95th Percentile MSE |
|---|---|---:|---:|---:|
| `iid_stratified` | Normal | 0.039187 | 0.004947 | 0.118261 |
| | DoS | 0.823826 | 0.953705 | 1.056621 |
| | Probe | 0.425041 | 0.228601 | 1.125126 |
| | R2L | 0.313220 | 0.083826 | 2.016270 |
| | U2R | 0.789482 | 0.632015 | 1.678674 |
| `subtype_option_a` | Normal | 0.033794 | 0.005089 | 0.118342 |
| | DoS | 0.340957 | 0.375196 | 0.776002 |
| | Probe | 0.384352 | 0.263219 | 1.245603 |
| | R2L | 1.691861 | 1.602175 | 2.080390 |
| | U2R | 4.363328 | 0.319213 | 14.057524 |
| `subtype_option_b` | Normal | 0.033794 | 0.005089 | 0.118342 |
| | DoS | 0.340957 | 0.375196 | 0.776002 |
| | Probe | 0.384352 | 0.263219 | 1.245603 |
| | R2L | 0.128642 | 0.062988 | 0.743732 |
| | U2R | 4.363328 | 0.319213 | 14.057524 |

Visualizations saved in:
- `experiments/results/autoencoder_error_distributions.png`
- `experiments/results/autoencoder_roc_pr_curves.png`

---

## 6. Comparison with Phase 2.1 Supervised Models

| Track | Model | Binary Prec | Binary Recall | Binary F1 | Val FPR | DoS Recall | Probe Recall | R2L Recall | U2R Recall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `iid_stratified` | `baseline_rf` | 0.9993 | 0.9993 | 0.9993 | 0.0006 | — | — | — | — |
| | `regularized_rf` | 0.9934 | 0.9993 | 0.9963 | 0.0058 | — | — | — | — |
| | `extra_trees` | 0.9995 | 0.9981 | 0.9988 | 0.0004 | — | — | — | — |
| | `autoencoder (p95)` | 0.9434 | 0.9236 | 0.9334 | 0.0483 | 93.66% | 91.85% | 37.37% | 100.00% |
| | `autoencoder (p97.5)` | 0.9666 | 0.8354 | 0.8962 | 0.0251 | 92.84% | 51.72% | 27.27% | 80.00% |
| `subtype_option_a` | `baseline_rf` | 0.9984 | 0.3513 | 0.5198 | 0.0003 | 3.76% | 65.97% | 0.00% | 0.00% |
| | `regularized_rf` | 0.9760 | 0.4007 | 0.5682 | 0.0053 | 3.37% | 65.97% | 2.20% | 7.69% |
| | `extra_trees` | 0.9995 | 0.5395 | 0.7007 | 0.0001 | 4.98% | 65.84% | 0.00% | 0.00% |
| | `autoencoder (p95)` | 0.8884 | 0.7770 | 0.8290 | 0.0529 | 73.74% | 81.78% | 98.90% | 84.62% |
| | `autoencoder (p97.5)` | 0.9371 | 0.7274 | 0.8190 | 0.0264 | 65.54% | 81.18% | 96.70% | 69.23% |
| `subtype_option_b` | `baseline_rf` | 1.0000 | 0.3336 | 0.5003 | 0.0000 | 3.71% | 65.71% | 0.00% | 0.00% |
| | `regularized_rf` | 0.9862 | 0.3865 | 0.5554 | 0.0036 | 3.27% | 67.58% | 2.58% | 7.69% |
| | `extra_trees` | 1.0000 | 0.4427 | 0.6138 | 0.0000 | 4.98% | 65.64% | 0.00% | 0.00% |
| | `autoencoder (p95)` | 0.8891 | 0.6421 | 0.7457 | 0.0529 | 73.74% | 81.78% | 12.47% | 84.62% |
| | `autoencoder (p97.5)` | 0.9374 | 0.5996 | 0.7313 | 0.0264 | 65.54% | 81.18% | 11.35% | 69.23% |

*(Note: Phase 2.1 per-class recall for `iid_stratified` was not recorded in `autoencoder_metrics.json`; Phase 2.1 subtype tracks compared against `baseline_rf`, `regularized_rf`, and `extra_trees`.)*

---

## 7. Key Findings & Limitations

1. **Complementary strength on unseen attack subtypes (`subtype_option_a`):**
   Supervised RF/ExtraTrees models memorize seen subtype signatures and fail severely on unseen subtypes (`DoS` recall `3.37%–4.98%`, `R2L` `0.00%–2.20%`, `U2R` `0.00%–7.69%`). By modeling only the Normal traffic manifold, the Autoencoder at `p97.5` raises `DoS` recall to `65.54%`, `Probe` to `81.18%`, held-out `R2L` to `96.70%` (`88/91`), and held-out `U2R` to `69.23%` (`9/13`), improving overall binary F1 from `0.5198` (`baseline_rf`) to `0.8190`.
2. **Critical blind spot on normal-like attack traffic (`subtype_option_b` / `warezclient`):**
   When `warezclient` (`890` FTP/data R2L rows) is held out in `subtype_option_b`, its features closely mirror benign FTP traffic. Its median reconstruction error (`0.062988`) falls well below even the `p95` threshold (`0.114211`), limiting `R2L` recall to `12.47%` (`p95`) and `11.35%` (`p97.5`). Even under IID validation, seen `R2L` subtypes exhibit a low median MSE (`0.083826`, `37.37%` recall at `p95`). Unsupervised reconstruction error alone cannot reliably separate stealthy application-layer attacks that stay close to the Normal feature manifold.
3. **False-positive rate (~100x higher than supervised trees):**
   Calibration percentiles closely predict actual validation FPR (`~4.8%–5.3%` at `p95`, `~2.5%–2.6%` at `p97.5`, `~1.1%–1.3%` at `p99`), which is roughly two orders of magnitude higher than `baseline_rf` (`0.0000–0.0006`) and `extra_trees` (`0.0000–0.0004`). Raising the threshold to `p99` lowers FPR to `1.05%–1.31%` but sharply degrades `Probe` recall (`18.15%–36.62%`).
4. **Operational implication:**
   An unsupervised Autoencoder should **not** replace the production Random Forest for autonomous blocking (`auto-block` policy requires ultra-low FPR), nor can it provide 5-class attack attribution. Instead, it is a strong candidate for a **secondary anomaly/escalation signal** (flagging out-of-distribution connections for analyst review or `alert`/`rate-limit` workflows alongside supervised classification).
