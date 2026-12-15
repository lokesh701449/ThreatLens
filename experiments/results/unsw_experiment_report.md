# ThreatLens — NF-UNSW-NB15-v2 Initial ML Experiment Report

## 1. Objective & Isolation

This report documents an independent binary classification experiment on `NF-UNSW-NB15-v2.csv` (`2,390,275` rows, `43` NetFlow v2 features) executed on an 8 GB RAM CPU-only Mac without modifying ThreatLens production ML artifacts, backend API, React frontend, SQLite database, `requirements.txt`, or NSL-KDD experiments.

- **Script:** `experiments/run_unsw_experiment.py`
- **Metrics JSON:** `experiments/results/unsw_experiment_metrics.json`
- **Plots:**
  - `experiments/results/unsw_feature_model_comparison.png`
  - `experiments/results/unsw_per_attack_recall.png`

---

## 2. Memory-Efficient Preprocessing & Leakage-Free Split

### 2.1 Chunked Deduplication & Split Design
1. **Column selection by CSV name:** Columns were selected explicitly by header name rather than position (`NetFlow_v2_Features.csv` differs in column order at 8 indices).
2. **Excluded identifiers/targets:** `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`, `Label` (binary target), and `Attack` (retained only for post-hoc per-category recall reporting; conflicting `Attack` subtypes were never mixed during training).
3. **Deduplication & split (`RANDOM_STATE = 42`):**
   - Streamed all `2,390,275` rows via `pandas.read_csv(..., chunksize=100_000, low_memory=False)`.
   - Deduplicated to **`1,983,486` unique 41-feature records** (`1,911,666` Benign / `71,820` Attack; `0` binary label conflicts).
   - Split `80% / 20%` stratified into `1,586,788` train-pool rows and `396,697` held-out validation rows (`382,334` Benign / `14,363` Attack), after dropping `1` validation row whose 39-feature (`Config B`) vector overlapped the training pool.
   - Sampled a deterministic stratified **`250,000`-row training subset** (`240,948` Benign / `9,052` Attack) from the training pool to respect the 8 GB RAM / CPU budget while evaluating on all **`396,697` unseen unique validation flows**.

### 2.2 Feature Transformations
- Non-finite / negative values clamped defensively to `>= 0`.
- **21 skewed rate/volume/duration features** (`IN_BYTES`, `OUT_BYTES`, `IN_PKTS`, `OUT_PKTS`, `FLOW_DURATION_MILLISECONDS`, `DURATION_IN`, `DURATION_OUT`, `SRC_TO_DST_SECOND_BYTES`, `DST_TO_SRC_SECOND_BYTES`, `RETRANSMITTED_*`, `*_AVG_THROUGHPUT`, `NUM_PKTS_*`, `DNS_TTL_ANSWER`) transformed via `np.log1p` to tame values up to `1.57e15`.
- **4 discrete protocol/app features** (`PROTOCOL`, `L7_PROTO`, `DNS_QUERY_TYPE`, `FTP_COMMAND_RET_CODE`) encoded via `OneHotEncoder(min_frequency=0.001, handle_unknown="ignore")` (`59` encoded dims in Config A, `57` in Config B), avoiding high-cardinality explosion on `L4_DST_PORT` (`64,625` unique ports) and `DNS_QUERY_ID`.
- All numeric columns scaled with `StandardScaler()` (fit on training data only) and cast to `float32`.

---

## 3. Feature Configurations & Models Tested

### Feature Configurations
- **Config A (`config_a_all_non_ip`):** All `41` usable non-IP, non-target features (`59` encoded dims).
- **Config B (`config_b_no_ip_no_ttl`):** Config A excluding `MIN_TTL` and `MAX_TTL` (`39` raw / `57` encoded dims).
- **Config C (`config_c_ttl_only`):** `MIN_TTL` and `MAX_TTL` only (`2` dims) to measure topology-shortcut dependence.

### Models (`random_state=42`, CPU-only)
1. **Random Forest:** `RandomForestClassifier(n_estimators=100, max_depth=24, min_samples_leaf=4, class_weight="balanced", n_jobs=2)`
2. **ExtraTrees:** `ExtraTreesClassifier(n_estimators=100, max_depth=24, min_samples_leaf=4, class_weight="balanced", n_jobs=2)`
3. **PyTorch MLP:** `D -> 128 -> 64 -> 32 -> 1` (`BatchNorm1d`, `ReLU`, `Dropout(0.15)`), `BCEWithLogitsLoss(pos_weight=26.6175)`, `Adam(lr=1e-3, weight_decay=1e-5)`, `batch_size=1024`, internal `10%` early stopping (`patience=4`).

---

## 4. Validation Results (`396,697` Unseen Unique Flows)

| Config | Model | Acc | Prec | Recall | F1 | ROC-AUC | PR-AUC | FPR | Confusion (TN / FP / FN / TP) | Train (s) | Batch / 1-Row (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|
| **A (All 41)** | **Random Forest** | **0.9952** | **0.8823** | **0.9997** | **0.9373** | **0.9996** | **0.9848** | **0.00501** | 380,418 / 1,916 / 4 / 14,359 | 12.30 | 0.0017 / 13.15 |
| | ExtraTrees | 0.9951 | 0.8804 | 0.9997 | 0.9363 | 0.9994 | 0.9818 | 0.00510 | 380,384 / 1,950 / 4 / 14,359 | 7.91 | 0.0022 / 12.88 |
| | PyTorch MLP | 0.9937 | 0.8515 | 0.9992 | 0.9194 | 0.9991 | 0.9630 | 0.00655 | 379,831 / 2,503 / 12 / 14,351 | 10.90 | 0.0002 / 0.07 |
| **B (No TTL, 39)** | **Random Forest** | **0.9949** | **0.8773** | **0.9992** | **0.9343** | **0.9995** | **0.9840** | **0.00525** | 380,327 / 2,007 / 12 / 14,351 | 7.59 | 0.0022 / 13.07 |
| | ExtraTrees | 0.9947 | 0.8721 | 0.9991 | 0.9313 | 0.9993 | 0.9775 | 0.00551 | 380,229 / 2,105 / 13 / 14,350 | 8.23 | 0.0028 / 13.15 |
| | PyTorch MLP | 0.9938 | 0.8545 | 0.9997 | 0.9214 | 0.9991 | 0.9654 | 0.00640 | 379,889 / 2,445 / 4 / 14,359 | 17.28 | 0.0002 / 0.07 |
| **C (TTL Only, 2)** | Random Forest | 0.9907 | 0.7953 | 0.9989 | 0.8855 | 0.9954 | 0.8040 | 0.00966 | 378,641 / 3,693 / 16 / 14,347 | 3.32 | 0.0008 / 13.02 |
| | ExtraTrees | 0.9906 | 0.7952 | 0.9989 | 0.8855 | 0.9954 | 0.8040 | 0.00966 | 378,640 / 3,694 / 16 / 14,347 | 1.09 | 0.0008 / 12.99 |
| | PyTorch MLP | 0.9889 | 0.7650 | 1.0000 | 0.8668 | 0.9953 | 0.8021 | 0.01154 | 377,921 / 4,413 / 0 / 14,363 | 12.42 | 0.0001 / 0.06 |

### Per-Category Attack Detection Recall (Config A vs Config B, Random Forest)
- **Config A (`MIN_TTL` & `MAX_TTL` kept):** `Analysis` 98.53% (67/68), `Backdoor` 100.00% (66/66), `DoS` 99.85% (679/680), `Exploits` 99.98% (5893/5894), `Fuzzers` 100.00% (4115/4115), `Generic` 99.91% (1064/1065), `Reconnaissance` 100.00% (2151/2151), `Shellcode` 100.00% (283/283), `Worms` 100.00% (41/41).
- **Config B (`MIN_TTL` & `MAX_TTL` removed):** `Analysis` 97.06% (66/68), `Backdoor` 100.00% (66/66), `DoS` 99.85% (679/680), `Exploits` 99.86% (5886/5894), `Fuzzers` 100.00% (4115/4115), `Generic` 99.91% (1064/1065), `Reconnaissance` 100.00% (2151/2151), `Shellcode` 100.00% (283/283), `Worms` 100.00% (41/41).

---

## 5. Interpretation & Comparison with NSL-KDD

1. **Best Model & Configuration:**
   - **Random Forest on Config A** achieved the strongest overall metrics (`F1 = 0.9373`, `PR-AUC = 0.9848`, `ROC-AUC = 0.9996`, `Recall = 0.9997`, `FPR = 0.00501`).
   - **Random Forest on Config B** (no IPs and no TTL) is nearly identical (`F1 = 0.9343`, `PR-AUC = 0.9840`, `Recall = 0.9992`, `FPR = 0.00525`), showing that genuine behavioral flow features (`IN_BYTES`, `OUT_BYTES`, ports, flags, throughput, retransmissions) already separate UNSW-NB15 attacks from benign flows without IP or TTL leakage.
2. **TTL Shortcut Dependence (Config C):**
   - **Crucial caution:** `MIN_TTL` and `MAX_TTL` alone (`Config C`) achieve `0.9954` ROC-AUC, `0.9989–1.0000` recall, and `0.8855` F1—confirming our audit warning that UNSW-NB15 has strong testbed TTL artifacts (`98.39%` of benign traffic uses `MIN_TTL=31`, whereas `99.78%` of attacks use `MIN_TTL=254` or `62`). Including TTL inflated `PR-AUC` slightly from `0.9840` to `0.9848`, but in production deployment TTL values depend on Internet routing hops and would misclassify external traffic.
3. **PyTorch MLP vs Tree Models:**
   - The PyTorch MLP achieved comparable recall (`0.9992–0.9997`) and much faster single-row CPU inference (`~0.07 ms` vs `~13.1 ms` for RF/ET), **but scored consistently lower precision (`0.8515–0.8545` vs `0.8773–0.8823`), lower F1 (`0.9194–0.9214` vs `0.9343–0.9373`), lower PR-AUC (`0.9630–0.9654` vs `0.9840–0.9848`), and ~25–30% more false positives** (`~2,445–2,503` vs `~1,916–2,007` FPs). Class weighting via `pos_weight=26.62` makes the DNN slightly noisier near the decision boundary than bagged decision trees.
4. **Comparison with ThreatLens NSL-KDD Results:**
   - On NSL-KDD (`KDDTrain+` IID validation), the production Random Forest gets `99.94%` 5-class accuracy and `0.00059` FPR, then drops sharply on `KDDTest+` (`73.67%` binary F1, `59.53%` recall, `2.75%` FPR) due to unseen attack subtypes.
   - On NF-UNSW-NB15-v2 Config B (39 non-IP/non-TTL NetFlow features), Random Forest achieves `0.9343` F1 and `0.9992` recall on `396,697` unseen flows, **but its `0.525%` FPR (`2,007` false alarms out of `382,334` benign flows)** translates to `~87.7%` precision under 24:1 imbalance—higher false-alarm volume than NSL-KDD IID. Moreover, this split is still single-dataset random stratified (no cross-domain or unseen-attack holdout yet).
5. **Production Recommendation:**
   - Do **not** integrate yet: ThreatLens's backend schema (`FlowFeatures`), simulator (`KDDTest+`), and SQLite pipeline expect NSL-KDD's 41 features, not NetFlow v2 features. Additionally, UNSW-NB15 models must drop IPs & TTL (`Config B`), calibrate thresholds to bring FPR well below `0.5%`, and undergo unseen-attack / temporal holdout testing first.
