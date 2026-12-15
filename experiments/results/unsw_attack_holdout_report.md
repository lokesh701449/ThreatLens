# ThreatLens — UNSW-NB15 Attack-Family Holdout Experiment Report

## 1. Objective & Scope

This isolated experiment tests whether the baseline `RandomForestClassifier` trained on **Config B** (`39` features: excluding `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`, `MIN_TTL`, `MAX_TTL`, `Label`, and `Attack`) can detect **unseen UNSW-NB15 attack families** completely excluded from training, preprocessing fitting, and threshold selection (`0.5` fixed).

- **Script:** `experiments/run_unsw_attack_holdout.py`
- **Metrics JSON:** `experiments/results/unsw_attack_holdout_metrics.json`
- **Model:** `RandomForestClassifier(n_estimators=100, max_depth=24, min_samples_leaf=4, class_weight="balanced", n_jobs=2, random_state=42)`
- **Target:** Binary `Label` (`0` = Benign, `1` = Attack). All metrics are reported directly on held-out `Benign` + unseen attack families.

---

## 2. Config B Deduplication & Holdout Design

1. **Deduplication & Conflict Removal (`CHUNK_SIZE = 100,000`):**
   - Streamed `2,390,275` raw CSV rows -> `1,983,483` unique Config B (`39`-feature) hashes.
   - Removed **`2` binary-label conflicting groups** (`Label=0` and `Label=1` sharing identical 39 features) and **`828` attack-subtype conflicting groups**, ensuring every remaining unique Config B vector has a single unambiguous `Label` and `Attack` family.
   - Retained **`1,982,655` clean unique Config B rows**: `Benign=1,911,664`, `Exploits=29,167`, `Fuzzers=20,055`, `Reconnaissance=10,572`, `Generic=5,365`, `DoS=3,549`, `Shellcode=1,427`, `Analysis=367`, `Backdoor=335`, `Worms=154`.
2. **Shared Benign Split (`80% / 20%`, `RANDOM_STATE = 42`):**
   - `Benign` train pool: `1,529,331` rows (`80%`)
   - `Benign` test set: `382,333` rows (`20%`, shared identically across Experiment A and Experiment B)
3. **Training & Testing Splits (`250,000` stratified training sample for 8 GB RAM CPU execution):**
   - **Experiment A (Hold out `Backdoor`, `Worms`, `Shellcode`):**
     - Train (`250,000` rows, `58` encoded dims): `239,196` Benign + `10,804` seen attacks (`Exploits=4,562`, `Fuzzers=3,137`, `Reconnaissance=1,654`, `Generic=839`, `DoS=555`, `Analysis=57`). Held-out count in train = **`0`**.
     - Test (`384,249` rows): `382,333` Benign + `1,916` held-out attacks (`Backdoor=335`, `Shellcode=1,427`, `Worms=154`).
   - **Experiment B (Hold out `Exploits`):**
     - Train (`250,000` rows, `57` encoded dims): `243,345` Benign + `6,655` seen attacks (`Fuzzers=3,191`, `Reconnaissance=1,682`, `Generic=854`, `DoS=565`, `Shellcode=227`, `Analysis=58`, `Backdoor=53`, `Worms=25`). Held-out count in train = **`0`**.
     - Test (`411,500` rows): `382,333` Benign + `29,167` held-out `Exploits`.

---

## 3. Results Summary

### 3.1 Binary Classification & Timing Metrics

| Experiment | Train (Ben / Atk) | Test (Ben / Atk) | Acc | Prec | Recall | F1 | ROC-AUC | PR-AUC | FPR | Confusion (TN / FP / FN / TP) | Train (s) | Batch / 1-Row (`n_jobs=2` vs `1`) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| **Exp A** (`Backdoor, Worms, Shellcode`) | 239,196 / 10,804 | 382,333 / 1,916 | 0.9949 | 0.4950 | 1.0000 | 0.6622 | 0.9983 | 0.6972 | 0.00511 | 380,378 / 1,955 / 0 / 1,916 | 7.72 | 0.597s (0.0016ms/r) / 12.82ms vs 4.95ms |
| **Exp B** (`Exploits`) | 243,345 / 6,655 | 382,333 / 29,167 | 0.9950 | 0.9387 | 0.9948 | 0.9659 | 0.9983 | 0.9648 | 0.00496 | 380,437 / 1,896 / 153 / 29,014 | 6.50 | 0.666s (0.0016ms/r) / 13.12ms vs 4.93ms |

*(All metrics were calculable; note `n_jobs=1` removes joblib IPC dispatch overhead on single-row calls, lowering latency from `~13.0 ms` to `~4.94 ms`.)*

### 3.2 Held-Out Attack-Family Recall

| Experiment | Held-Out Family | Support | Detected | Recall | Mean Prob | Median Prob |
|---|---|---:|---:|---:|---:|---:|
| **Exp A** | `Backdoor` | 335 | 335 | **100.00%** | 0.9721 | 0.9921 |
| | `Worms` | 154 | 154 | **100.00%** | 0.9961 | 0.9980 |
| | `Shellcode` | 1,427 | 1,427 | **100.00%** | 0.9009 | 0.9766 |
| **Exp B** | `Exploits` | 29,167 | 29,014 | **99.48%** | 0.9284 | 0.9666 |

---

## 4. Key Findings & Honest Interpretation

1. **Near-100% unseen-family attack recall on UNSW-NB15 Config B:**
   Unlike NSL-KDD (where holding out unseen subtypes or evaluating `KDDTest+` dropped Random Forest recall sharply—e.g. `3.50%` on `R2L` and `10.45%` on `U2R`), Random Forest trained on UNSW-NB15 Config B detects **`100.00%`** of unseen `Backdoor`, `Worms`, and `Shellcode` (`1,916/1,916`) and **`99.48%`** of unseen `Exploits` (`29,014/29,167`), with median attack probabilities above `0.966`.
2. **Base-rate precision drop in Experiment A (`49.50%` Precision, `0.6972` PR-AUC):**
   Even though Experiment A achieved `100.00%` recall and nearly the same `0.511%` FPR as the random-split baseline (`0.525%`), holding out only `1,916` rare attack flows against `382,333` Benign flows yields a **199.5 : 1** test imbalance (`0.50%` positives). At that rarity, `1,955` false positives exceed the `1,916` true positives, cutting Precision to `0.4950` and PR-AUC to `0.6972`.
3. **Why unseen-family recall stays so high (behavioral signal + testbed generator fingerprint):**
   - On one hand, NetFlow features (`MIN_IP_PKT_LEN`, `SHORTEST_FLOW_PKT`, `TCP_FLAGS`, `PROTOCOL`, throughput, retransmissions) share common exploit/payload patterns across `Exploits`, `Fuzzers`, `Backdoor`, `Shellcode`, and `Worms`.
   - On the other hand, as established in `experiments/results/unsw_validation_audit.md`, UNSW-NB15 still has strong testbed-wide differences between IXIA benign flows (`MIN_IP_PKT_LEN=52`, ports `6881`/`5190`) and attack-tool flows (`MIN_IP_PKT_LEN=40`/`0`) that persist even after removing IP addresses and TTLs.
4. **Operational readiness:**
   Do **not** integrate into ThreatLens production yet: `0.50%–0.51%` FPR still produces `~1,900` false alarms per `382k` benign flows (giving `<50%` precision when real attacks are rare), and UNSW-NB15's 39 NetFlow v2 features are incompatible with ThreatLens's NSL-KDD 41-feature contract.
