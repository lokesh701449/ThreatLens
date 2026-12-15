# ThreatLens — UNSW-NB15 Validation Integrity Audit

**Scope:** Read-only audit of `experiments/run_unsw_experiment.py`, `experiments/results/unsw_experiment_metrics.json`, `experiments/results/unsw_experiment_report.md`, `experiments/results/unsw_dataset_audit.md`, and `data/raw/unsw_nb15/fe6cb615d161452c_MOHANAD_A4706/data/NF-UNSW-NB15-v2.csv`. No models were retrained and no existing experiment scripts, metrics, production code, database tables, or Git commits were modified.

---

## Executive Summary

1. **Confirmed Issues:**
   - **Single-row inference timing is non-comparable (`n_jobs=2` IPC bias):** `RandomForestClassifier` and `ExtraTreesClassifier` ran with `n_jobs=2`, so their reported `~12.88–13.15 ms` single-row latency (`Config C` with 2 features still took `12.99–13.02 ms`) measures `joblib`/loky worker dispatch overhead rather than model inference cost, whereas `UNSWBinaryMLP` ran single-threaded on CPU (`0.0627–0.0688 ms`). Iteration counts (`20` vs `50`) and batch sizes (`50,000` vs `8,192`) also differed.
   - **Strong non-IP/non-TTL synthetic/testbed fingerprints remain in Config B:** Even after removing `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`, `MIN_TTL`, and `MAX_TTL`, packet-header/traffic-generator fingerprints strongly separate synthetic benign (`IXIA PerfectStorm`) traffic from attack tools—most notably `MIN_IP_PKT_LEN=52` (`1,835,416` Benign vs `13` Attack, `0.00%` attack) vs `MIN_IP_PKT_LEN=40` (`52,880` Attack vs `15,249` Benign, `77.62%` attack), rare IP protocols (`47, 41, 33, 53, 55` at `100.00%` attack), and destination ports (`6881` at `0.00%` attack across `118,174` rows vs port `0` at `93.91%` attack).
   - **Random stratified splitting mixes all capture batches and attack families:** Although `NF-UNSW-NB15-v2.csv` has no timestamp column, raw row ordering reveals capture blocks (Chunks `1–9` contain `900,000` consecutive `0.00%`-attack rows; Chunks `11–23` contain `5.59%–8.88%` attacks). Random splitting across the deduplicated dataset evaluates interpolation within known attack families and the same simulated hosts rather than generalization to unseen attack families or future captures.
   - **Per-row probabilities were not persisted:** `roc_auc` and `pr_auc` cannot be recalculated post-hoc from `unsw_experiment_metrics.json` alone (verified by code inspection only).

2. **Checks That Passed:**
   - **Zero train/validation feature overlap (verified with 128-bit `BLAKE2b`):** `0` shared 41-feature (`Config A`) vectors and `0` shared 39-feature (`Config B`) vectors between the `250,000` training rows and `396,697` validation rows (`250,000/250,000` and `396,697/396,697` internally unique on both Config A and Config B).
   - **Consistent validation cohort across Configs A, B, and C:** Every configuration evaluated the exact same `396,697` rows (`382,334` Benign, `14,363` Attack).
   - **Strict preprocessing & early-stopping isolation:** `StandardScaler` and `OneHotEncoder` were fitted strictly on `df_train` inside the config loop (`pre.fit_transform(tr_clean)` -> `pre.transform(va_clean)`), and PyTorch early stopping used a `10%` stratified split of `X_tr` only (`df_val` was never touched during fit or stopping).
   - **Confusion-matrix arithmetic verified:** All saved `accuracy`, `precision`, `recall`, `f1`, and `fpr` values match their `confusion_matrix` (`tn, fp, fn, tp`) within `4.93e-07`, and `sum(per_attack_recall.support) == tp + fn = 14,363` and `sum(per_attack_recall.detected) == tp` across all 9 runs (`0` mismatches).

---

## A. Split Integrity Audit

### 1. Train/Validation Feature Overlap (Independent BLAKE2b-128 Verification)
Re-running `load_deduplicated_splits()` (read-only, no model training) and computing exact 128-bit `BLAKE2b` digests over Python row tuples confirmed:
- **Config A (41 features):** `0` overlapping feature vectors between `df_train` (`250,000/250,000` unique) and `df_val` (`396,697/396,697` unique).
- **Config B (39 features, excluding `MIN_TTL` and `MAX_TTL`):** `0` overlapping feature vectors between `df_train` (`250,000/250,000` unique) and `df_val` (`396,697/396,697` unique).

### 2. Validation Cohort Consistency Across Configurations
In `run_unsw_experiment.py` (lines 557–596), `df_train` (`250,000` rows: `240,948` Benign / `9,052` Attack) and `df_val` (`396,697` rows: `382,334` Benign / `14,363` Attack) are materialized once and sliced per configuration (`configs = {config_a_all_non_ip, config_b_no_ip_no_ttl, config_c_ttl_only}`). Consequently, all three configurations evaluate the exact same validation rows and attack-category supports:
- `Val`: `Benign=382,334`, `Exploits=5,894`, `Fuzzers=4,115`, `Reconnaissance=2,151`, `Generic=1,065`, `DoS=680`, `Shellcode=283`, `Analysis=68`, `Backdoor=66`, `Worms=41` (`14,363` total attacks).
- `Train`: `Benign=240,948`, `Exploits=3,729`, `Fuzzers=2,627`, `Reconnaissance=1,289`, `Generic=663`, `DoS=469`, `Shellcode=168`, `Analysis=50`, `Backdoor=36`, `Worms=21` (`9,052` total attacks).

### 3. Explanation of the Single Dropped Validation Row (`dropped_config_b_overlap = 1`)
Deduplication on Config A (`41` features) yielded `1,983,486` unique rows, which were split `80/20` into `1,586,788` `pool_pos` and `396,698` `val_pos` rows. Removing `MIN_TTL` and `MAX_TTL` collapsed `3` pairs (`1,983,483` unique Config B vectors), one of which crossed `pool_pos`/`val_pos`. Inspecting the raw CSV directly revealed the exact colliding pair:
- **Dropped validation row (raw idx `20637`):** `Label=1`, `Attack=Exploits`, `MIN_TTL=62`, `MAX_TTL=62`, `PROTOCOL=17`, `L4_DST_PORT=67`, `IN_BYTES=1152`, `OUT_BYTES=0`, `175.45.176.0 -> 149.171.126.11`.
- **Matching training-pool row (raw idx `1111139`):** `Label=1`, `Attack=DoS`, `MIN_TTL=254`, `MAX_TTL=254`, `PROTOCOL=17`, `L4_DST_PORT=67`, `IN_BYTES=1152`, `OUT_BYTES=0`, `175.45.176.1 -> 149.171.126.13`.

Because both rows share all 39 non-IP, non-TTL features identically, the Config B guard (lines 158–163) removed raw row `20637` from `val_pos`, leaving `396,697` validation rows.

### 4. Preprocessing Isolation & Early-Stopping Leakage Check
- **Preprocessing (`lines 591–596`):** `sanitize_features()` applies deterministic elementwise clipping and `np.log1p` (no dataset-wide fit parameters). `build_preprocessor()` fits `StandardScaler` and `OneHotEncoder(min_frequency=0.001)` exclusively on `tr_clean` (`pre.fit_transform(tr_clean)`), then applies `pre.transform(va_clean)`.
- **Early stopping (`lines 293–352`):** `train_and_eval_dnn()` splits `X_tr` (`250,000`) internally via `StratifiedShuffleSplit(test_size=0.10)` into `225,000` fit rows and `25,000` early-stopping rows. `X_va` and `y_va` are never passed into `fit`, early stopping, or threshold tuning (`0.5` fixed).

---

## B. Dataset Bias & Shortcut Investigation

### 1. Capture-Batch Ordering in the Raw CSV
`NF-UNSW-NB15-v2.csv` contains no timestamp or session-ID column, but streaming the 24 `100,000`-row chunks shows clear capture-batch structure:
- **Chunk `0` (`0–99,999`):** `3,269` attacks (`3.27%`)
- **Chunks `1–9` (`100,000–999,999`, 900,000 consecutive rows):** **`0` attacks (`0.00%`)**
- **Chunk `10` (`1,000,000–1,099,999`):** `694` attacks (`0.69%`)
- **Chunks `11–23` (`1,100,000–2,390,274`):** `5.59%–8.88%` attacks (`5,044–8,881` per chunk)

### 2. Non-IP / Non-TTL Feature Distributions & Testbed Fingerprints
Excluding IP addresses (`175.45.176.0–3` = 100% of attacks; `59.166.0.0–9` = benign) and TTLs (`MIN_TTL=31` = 100% benign) removes the most explicit testbed shortcuts, yet strong generator/tool correlations remain across Config B features:

| Feature | Top Benign-Skewed Pattern | Top Attack-Skewed Pattern | Interpretation |
|---|---|---|---|
| `MIN_IP_PKT_LEN` | `52`: `1,835,416` B / `13` A (`0.00%` atk) | `40`: `15,249` B / `52,880` A (`77.62%` atk); `0`: `16,702` B / `36,376` A (`68.53%` atk) | Benign IXIA TCP generator nearly always includes 12B TCP options (`52B`), whereas attack tools emit bare `40B` IP+TCP headers or fragmented/non-IP `0`. Likely tool-stack fingerprint rather than explicit label leakage, but risky across different OSes/NATs. |
| `SHORTEST_FLOW_PKT` | `52`: `1,835,553` B / `1,798` A (`0.10%` atk) | `40`: `15,312` B / `52,979` A (`77.58%` atk) | Mirrors `MIN_IP_PKT_LEN` TCP-header-size split. |
| `PROTOCOL` | `6` (TCP): `3.18%` atk; `17` (UDP): `4.22%` atk | `1` (ICMP): `77.70%` atk; `89` (OSPF): `59.72%` atk; `2`: `98.08%`; `47/41/33/53/55`: `100%` atk | Rare L3 protocols are nearly exclusive to attack traffic because the synthetic benign generator mainly emits TCP/UDP/standard DNS/FTP. |
| `L4_DST_PORT` | `6881`: `118,174` B / `0` A (`0.00%`); `5190`: `0.03%` atk; `22`: `0.04%` atk | `0`: `896` B / `13,826` A (`93.91%` atk) | Port `0` (ICMP/non-port/scans) strongly flags attacks; benign background simulation uses fixed app ports (`6881`, `5190`). |
| `TCP_FLAGS` | `27` (`SYN+ACK+PSH+FIN`): `1.24%` atk | `19` (`SYN+ACK+FIN`): `5,784` B / `32,290` A (`84.81%` atk) | Unusual flag combinations (`19`) reflect scanning/reset-heavy attacks (partly genuine behavioral signal). |

**Caution:** Correlation alone does not prove label leakage—for example, `TCP_FLAGS=19` or `L4_DST_PORT=0` partly reflects genuine reconnaissance/exploit mechanics—but the near-deterministic split in `MIN_IP_PKT_LEN=52` vs `40` and fixed benign application ports helps explain why Config B still reaches `0.9343` F1 without TTLs.

---

## C. Evaluation Reliability

### 1. Metric & Class-Count Verification
- **Confusion-matrix recalculation:** Recomputing `accuracy`, `precision`, `recall`, `f1`, and `fpr` from `confusion_matrix` across all 9 `(config, model)` runs matched `unsw_experiment_metrics.json` to `4.93e-07` (6-decimal JSON rounding).
- **Attack-category sum check:** Across all 9 runs, `sum(per_attack_recall[c].support) == tp + fn == 14,363` and `sum(per_attack_recall[c].detected) == tp` with `0` discrepancies.
- **Imbalance awareness:** Validation retains the natural post-deduplication class imbalance (`382,334` Benign / `14,363` Attack = `26.62 : 1`), explaining why `0.501%–0.655%` FPR yields `1,916–2,503` false alarms and `85.15%–88.23%` precision despite `~99.5%` accuracy.
- **Per-row scores caveat:** `y_prob` arrays were not saved to disk, so `roc_auc` and `pr_auc` cannot be recomputed independently from saved artifacts; code inspection (lines 456–457) confirms standard `roc_auc_score(y_true, y_prob)` and `average_precision_score(y_true, y_prob)`.
- **Deduplication side effect on `Attack` subtype labels:** `load_deduplicated_splits()` keeps the first CSV occurrence (`first_idx`) of each unique 41-feature vector. While binary `Label` never conflicts (`0` conflicts), the `2,450` attack-only duplicate groups (`14,488` rows) carry conflicting `Attack` subtype strings, so `per_attack_recall` treats the first-seen subtype as representative (binary detection is unaffected).

### 2. Inference Latency Benchmarking Discrepancy
- **Unfair multiprocessing overhead on RF/ExtraTrees:** `train_and_eval_sklearn()` timed `clf.predict_proba(X_va[:1])` with `n_jobs=2` over `20` calls, producing `12.88–13.15 ms` regardless of feature count (`13.02 ms` even for 2-feature `Config C`!). That `~13 ms` is `joblib`/loky worker-dispatch overhead, not actual single-tree evaluation latency.
- **Asymmetric batch/loop parameters:** PyTorch MLP single-row timing used `50` iterations on CPU (single-threaded, `0.0627–0.0688 ms`) and batch chunks of `8,192`, whereas sklearn used `20` single-row iterations and batch chunks of `50,000`. Single-row latency comparisons in the report must not be used to argue PyTorch MLP is 200x faster than `n_jobs=1` Random Forest without re-benchmarking RF with `n_jobs=1`.

---

## D. Trust Assessment & Next Validation Experiment

### 1. Can Current Metrics Be Trusted?
- **Yes—as an initial leakage-free random-split benchmark within NF-UNSW-NB15-v2 (`Config B`):** Deduplication, scaling, early stopping, and binary metric calculations are sound and free of train/validation row overlap or IP/TTL leakage (`Config B`).
- **No—not as an estimate of real-world or unseen-attack generalization:** Random stratified splitting mixes flows from the same synthetic hosts, same capture window, and all 9 attack categories, and even `Config B` benefits from IXIA generator packet-size (`52B` vs `40B`) and port (`6881`) artifacts.

### 2. Single Most Useful Modest Next Validation Experiment
- **Why not a temporal holdout?** `NF-UNSW-NB15-v2.csv` lacks timestamps and session IDs, and naive row-order splits fail cleanly because Chunks `1–9` (`900,000` rows) contain `0` attacks.
- **Recommended experiment: Leave-Attack-Family-Out Evaluation on Config B (39 non-IP, non-TTL features):**
  - Hold out one or two unseen attack families in validation (e.g., **Track 1:** hold out `DoS + Backdoor + Worms`; **Track 2:** hold out `Exploits` or `Reconnaissance`), train `RandomForestClassifier` on `Benign` + the remaining attack families (`250k` capped stratified sample, deduplicated on Config B with conflicting-`Attack` duplicate groups dropped from the held-out/train boundary), and evaluate on `Benign` validation + held-out unseen attack families.
  - This directly tests whether Config B captures generalizable intrusion behavior or merely memorizes UNSW-NB15's known attack signatures—mirroring the exact Phase 2.1 subtype-holdout check that exposed NSL-KDD's generalization gap.
