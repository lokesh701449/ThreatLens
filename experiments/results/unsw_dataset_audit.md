# ThreatLens — NF-UNSW-NB15-v2 Dataset Audit Report

## 1. Dataset Overview & Manifest Integrity

- **Dataset Directory:** `data/raw/unsw_nb15/fe6cb615d161452c_MOHANAD_A4706/`
- **Main CSV:** `data/raw/unsw_nb15/fe6cb615d161452c_MOHANAD_A4706/data/NF-UNSW-NB15-v2.csv` (`441,867,785` bytes / `421.4 MB`)
- **Feature Documentation:** `data/raw/unsw_nb15/fe6cb615d161452c_MOHANAD_A4706/data/NetFlow_v2_Features.csv` (`2,115` bytes)
- **Provenance (`bag-info.txt`):** University of Queensland UQRDM dataset (`MOHANAD-A4706`, Mohanad Sarhan, Bagging-Date `2023-05-11`, `RAiD: https://hdl.handle.net/102.100.100/388313`).
- **Processing Method:** Streamed via `csv.reader` and `pandas.read_csv(..., chunksize=100_000, low_memory=False)` (24 chunks) to stay comfortably within the 8 GB RAM constraint without loading the full CSV into memory.

### SHA1 Manifest Verification
*(Note: BagIt manifests separate the hash and filename with a single space, so `shasum -a 1` was verified directly per file.)*

| Manifest | File | Expected SHA1 | Observed SHA1 | Status |
|---|---|---|---|---|
| `manifest-sha1.txt` | `data/NF-UNSW-NB15-v2.csv` | `dde9a9e38009ec60121cbb4fd884bf2c7cf5c0b0` | `dde9a9e38009ec60121cbb4fd884bf2c7cf5c0b0` | **PASS** |
| `manifest-sha1.txt` | `data/NetFlow_v2_Features.csv` | `6cf84d2d76c29321175d9429996d7cda2f3b15d6` | `6cf84d2d76c29321175d9429996d7cda2f3b15d6` | **PASS** |
| `tagmanifest-sha1.txt` | `bag-info.txt` | `b031226b48ca986693c41a168eba9ddf011441d7` | `b031226b48ca986693c41a168eba9ddf011441d7` | **PASS** |
| `tagmanifest-sha1.txt` | `bagit.txt` | `a7b95616bf7307fc398baeb04ce60a88ed370f51` | `a7b95616bf7307fc398baeb04ce60a88ed370f51` | **PASS** |
| `tagmanifest-sha1.txt` | `manifest-sha1.txt` | `7b8bf00413ffc29fb3d18f93294a22a0ba94cfd6` | `7b8bf00413ffc29fb3d18f93294a22a0ba94cfd6` | **PASS** |

---

## 2. Dimensions, Row Integrity & Schema Comparison

- **Exact Data Rows:** `2,390,275` (`2,390,276` lines including header)
- **Exact Columns:** `45` (`43` NetFlow v2 features + `2` label columns: `Label`, `Attack`)
- **Malformed Rows:** `0` (`csv.reader` confirmed every data row has exactly `45` fields; pandas chunked row total = `2,390,275`).
- **Missing / Infinite / Negative Values:**
  - Missing (`NaN`) values across all 45 columns: **`0`**
  - Infinite (`±inf`) values across all numeric columns: **`0`**
  - Negative (`< 0`) values across all numeric columns: **`0`**

### Header vs. `NetFlow_v2_Features.csv` Order Differences
All `43` documented feature names match the first `43` CSV columns as a set, **but 8 column positions differ in order** between `NetFlow_v2_Features.csv` and `NF-UNSW-NB15-v2.csv`:
- CSV puts `L4_SRC_PORT` (idx 1) before `IPV4_DST_ADDR` (idx 2); documentation reverses them.
- CSV puts `IN_PKTS` (idx 7) before `OUT_BYTES` (idx 8); documentation reverses them.
- CSV puts `TCP_FLAGS`, `CLIENT_TCP_FLAGS`, `SERVER_TCP_FLAGS` (idxs 10–12) before `FLOW_DURATION_MILLISECONDS` (idx 13); documentation puts `FLOW_DURATION_MILLISECONDS` at idx 10.
- Documentation errata observed in `NetFlow_v2_Features.csv`: `DURATION_OUT` repeats the `DURATION_IN` description (`"Client to Server stream duration (msec)"`), and line 36 (`NUM_PKTS_1024_TO_1514_BYTES`) contains a UTF-8 replacement character before `1024`.

---

## 3. All 43 Features & 2 Label Columns (Dtypes & Ranges)

All column dtypes were **100% consistent across all 24 chunks** (`3` `str` columns, `4` `float64` columns, `38` `int64` columns).

| # | Column | Observed Dtype | Role | Observed Min | Observed Max |
|---:|---|---|---|---|---|
| 1 | `IPV4_SRC_ADDR` | `str` | Feature (IP string) | — | — |
| 2 | `L4_SRC_PORT` | `int64` | Feature (port) | 0 | 65,535 |
| 3 | `IPV4_DST_ADDR` | `str` | Feature (IP string) | — | — |
| 4 | `L4_DST_PORT` | `int64` | Feature (port) | 0 | 65,535 |
| 5 | `PROTOCOL` | `int64` | Feature (IP proto) | 0 | 255 |
| 6 | `L7_PROTO` | `float64` | Feature (nDPI proto) | 0.0 | 248.0 |
| 7 | `IN_BYTES` | `int64` | Feature | 1 | 30,241,410 |
| 8 | `IN_PKTS` | `int64` | Feature | 1 | 22,894 |
| 9 | `OUT_BYTES` | `int64` | Feature | 0 | 14,658,518 |
| 10 | `OUT_PKTS` | `int64` | Feature | 0 | 11,078 |
| 11 | `TCP_FLAGS` | `int64` | Feature (bitmask) | 0 | 31 |
| 12 | `CLIENT_TCP_FLAGS` | `int64` | Feature (bitmask) | 0 | 31 |
| 13 | `SERVER_TCP_FLAGS` | `int64` | Feature (bitmask) | 0 | 31 |
| 14 | `FLOW_DURATION_MILLISECONDS` | `int64` | Feature | 0 | 4,294,965 |
| 15 | `DURATION_IN` | `int64` | Feature | 0 | 1,047 |
| 16 | `DURATION_OUT` | `int64` | Feature | 0 | 875 |
| 17 | `MIN_TTL` | `int64` | Feature | 0 | 255 |
| 18 | `MAX_TTL` | `int64` | Feature | 0 | 255 |
| 19 | `LONGEST_FLOW_PKT` | `int64` | Feature | 28 | 1,508 |
| 20 | `SHORTEST_FLOW_PKT` | `int64` | Feature | 28 | 1,508 |
| 21 | `MIN_IP_PKT_LEN` | `int64` | Feature | 0 | 680 |
| 22 | `MAX_IP_PKT_LEN` | `int64` | Feature | 28 | 1,508 |
| 23 | `SRC_TO_DST_SECOND_BYTES` | `float64` | Feature (heavy tail) | 52.0 | 1,572,819,414,509,520.0 |
| 24 | `DST_TO_SRC_SECOND_BYTES` | `float64` | Feature (heavy tail) | 0.0 | 261,705,812,041,460.0 |
| 25 | `RETRANSMITTED_IN_BYTES` | `int64` | Feature | 0 | 15,120,489 |
| 26 | `RETRANSMITTED_IN_PKTS` | `int64` | Feature | 0 | 11,442 |
| 27 | `RETRANSMITTED_OUT_BYTES` | `int64` | Feature | 0 | 7,329,139 |
| 28 | `RETRANSMITTED_OUT_PKTS` | `int64` | Feature | 0 | 5,536 |
| 29 | `SRC_TO_DST_AVG_THROUGHPUT` | `int64` | Feature (heavy tail) | 0 | 4,277,408,000 |
| 30 | `DST_TO_SRC_AVG_THROUGHPUT` | `int64` | Feature (heavy tail) | 0 | 4,293,904,000 |
| 31 | `NUM_PKTS_UP_TO_128_BYTES` | `int64` | Feature | 0 | 4,824 |
| 32 | `NUM_PKTS_128_TO_256_BYTES` | `int64` | Feature | 0 | 298 |
| 33 | `NUM_PKTS_256_TO_512_BYTES` | `int64` | Feature | 0 | 3,928 |
| 34 | `NUM_PKTS_512_TO_1024_BYTES` | `int64` | Feature | 0 | 800 |
| 35 | `NUM_PKTS_1024_TO_1514_BYTES` | `int64` | Feature | 0 | 19,676 |
| 36 | `TCP_WIN_MAX_IN` | `int64` | Feature | 0 | 65,533 |
| 37 | `TCP_WIN_MAX_OUT` | `int64` | Feature | 0 | 65,531 |
| 38 | `ICMP_TYPE` | `int64` | Feature | 0 | 65,317 |
| 39 | `ICMP_IPV4_TYPE` | `int64` | Feature | 0 | 255 |
| 40 | `DNS_QUERY_ID` | `int64` | Feature | 0 | 65,535 |
| 41 | `DNS_QUERY_TYPE` | `int64` | Feature | 0 | 55,937 |
| 42 | `DNS_TTL_ANSWER` | `int64` | Feature (heavy tail) | 0 | 4,283,358,309 |
| 43 | `FTP_COMMAND_RET_CODE` | `float64` | Feature | 0.0 | 501.0 |
| 44 | `Label` | `int64` | **Binary Target** | 0 | 1 |
| 45 | `Attack` | `str` | **Multiclass Target** | — | — |

---

## 4. Class Distributions & Label Consistency

### Binary Target (`Label`)
- `Label = 0` (`Benign`): **`2,295,222`** (`96.0233%`)
- `Label = 1` (`Attack`): **`95,053`** (`3.9767%`) — **24.15 : 1** benign-to-attack imbalance.

### Multiclass Target (`Attack`)
| Attack Class | Binary `Label` | Row Count | Share of Dataset |
|---|---:|---:|---:|
| `Benign` | 0 | 2,295,222 | 96.0233% |
| `Exploits` | 1 | 31,551 | 1.3200% |
| `Fuzzers` | 1 | 22,310 | 0.9334% |
| `Generic` | 1 | 16,560 | 0.6928% |
| `Reconnaissance` | 1 | 12,779 | 0.5346% |
| `DoS` | 1 | 5,794 | 0.2424% |
| `Analysis` | 1 | 2,299 | 0.0962% |
| `Backdoor` | 1 | 2,169 | 0.0907% |
| `Shellcode` | 1 | 1,427 | 0.0597% |
| `Worms` | 1 | 164 | 0.0069% |
| **Total** | — | **2,390,275** | **100.0000%** |

Cross-tabulation verified **100% consistency**: `Label == 0` occurs if and only if `Attack == "Benign"`, and every attack category maps strictly to `Label == 1`.

---

## 5. Categorical & Discrete Value Inspection

- **`IPV4_SRC_ADDR`:** `40` unique IPv4 addresses.
- **`IPV4_DST_ADDR`:** `40` unique IPv4 addresses.
- **`PROTOCOL`:** `255` unique values; dominated by TCP `6` (`1,830,978`), UDP `17` (`544,501`), ICMP `1` (`1,556`), OSPF `89` (`1,358`).
- **`L7_PROTO`:** `86` unique numeric codes; top values: `0.0` (`1,519,309`), `1.0` (`477,328`), `7.0` (`209,413`), `3.0` (`78,764`), `92.0` (`48,586`), `4.0` (`48,416`).
- **`L4_DST_PORT`:** `64,625` unique ports; top ports: `21` (`477,305`), `53` (`370,158`), `80` (`207,406`), `6881` (`118,174`), `5190` (`113,807`), `111` (`89,707`), `25` (`83,416`), `22` (`48,392`), `143` (`48,277`).
- **`TCP_FLAGS`:** `17` unique values; top: `27` (`1,288,332`), `0` (`559,310`), `24` (`431,343`), `25` (`51,019`), `19` (`38,074`).
- **`ICMP_IPV4_TYPE`:** `256` unique values; `0` (`696,854`), followed by values such as `27` (`204,433`), `35` (`143,486`), `66` (`143,382`). *(Note: `ICMP_IPV4_TYPE` is populated for many non-ICMP flows too—likely TCP/other header byte artifacts in nProbe export—requiring careful domain review before treating it purely as ICMP.)*
- **`DNS_QUERY_TYPE`:** `21` unique values; `0` (`2,019,915`), `1` (`347,701`), `255` (`22,335`).
- **`FTP_COMMAND_RET_CODE`:** `16` unique values; `0.0` (`1,957,522`), `125.0` (`127,537`), `229.0` (`127,483`), `230.0` (`86,830`), `331.0` (`44,246`), `221.0` (`42,622`).

---

## 6. Memory-Efficient Duplicate Row Check

### Method
To stay well within 8 GB RAM:
1. Pass 1 computed 64-bit hashes per row via `pandas.util.hash_pandas_object(..., index=False)` (`~19 MB` per `2.39M`-row `uint64` array) for both all 45 columns and the 43 feature columns.
2. Pass 2 streamed only candidate duplicate rows matching a colliding 64-bit hash and verified exact collisions using 128-bit `BLAKE2b` digests over full row tuples (`repr(row)` / `repr(row[:-2])`).

### Findings
- **Exact all-45-column duplicates (features + `Label` + `Attack`):** **`0`** extra duplicate rows.
- **Exact 43-feature duplicates (excluding `Label` and `Attack`):** **`12,038` extra duplicate rows** across **`2,450` distinct feature groups** (`14,488` total rows involved).
- **Binary (`Label`) conflicts among identical 43-feature rows:** **`0`** (no identical feature vector is simultaneously labeled both `Benign` and `Attack`).
- **Multiclass (`Attack`) conflicts among identical 43-feature rows:** **All `2,450` groups (`14,488` rows)** carry **conflicting attack subtype labels** for identical 43-feature tuples (for example, the same flow tuple appearing labeled as `Fuzzers`, `Backdoor`, `DoS`, `Exploits`, `Reconnaissance`, and `Generic`).
  - **Modeling impact:** Deduplicating by `(features, Label)` or removing/stratifying ambiguous attack-feature duplicates before train/validation splitting is essential to prevent train-test leakage and unrealistically optimistic/noisy multiclass evaluation.

---

## 7. Target Leakage & Testbed Shortcut Risks (Critical)

1. **`IPV4_SRC_ADDR` — 100% Testbed-Partitioned Attack Source Subnet:**
   - **100.00% of all `95,053` attacks originate from just 4 source IPs:**
     - `175.45.176.1`: `27,505` attacks (`87.39%` of its `31,473` flows)
     - `175.45.176.0`: `25,745` attacks (`87.25%` of its `29,507` flows)
     - `175.45.176.3`: `23,030` attacks (`76.71%` of its `30,023` flows)
     - `175.45.176.2`: `18,773` attacks (`83.43%` of its `22,502` flows)
   - All remaining `36` source IPs (`59.166.0.0–9`, `149.171.126.*`, `10.40.*`, `192.168.241.243`, `127.0.0.1`) have **`0` attacks (100.00% Benign)**.
   - Using `IPV4_SRC_ADDR` in any model teaches the testbed IP assignment rather than attack behavior (`175.45.176.0/30` alone gives 100% attack recall at 0.80% FPR).

2. **`IPV4_DST_ADDR` — Testbed-Partitioned Victim Subnet:**
   - `149.171.126.0–9` (`~2.25M` flows) are **100.00% Benign (`0` attacks)**.
   - `149.171.126.10–19` (`113,506` flows across top victim hosts) carry virtually all attacks (`~74.2%–92.6%` attack rate per host).
   - **Recommendation:** Drop `IPV4_SRC_ADDR` and `IPV4_DST_ADDR` (and consider whether `L4_SRC_PORT` ephemerality should be dropped or bucketed) before training behavioral IDS models.

3. **`MIN_TTL` and `MAX_TTL` — Severe Network-Topology Shortcut Leakage:**
   - `MIN_TTL = 31` covers **`2,258,181` flows (`98.39%` of all Benign traffic) at 100.00% Benign (`0` attacks)**.
   - `MAX_TTL in {31, 32}` covers **`2,258,184` flows at 100.00% Benign (`0` attacks)**.
   - Conversely, **`99.78%` of all attack flows (`94,847 / 95,053`)** have `MIN_TTL in {254, 62}` (`71,007` and `23,840` respectively), while the remaining `205` attack flows in the top buckets have `MIN_TTL = 0`.
   - **Recommendation:** Treat `MIN_TTL` and `MAX_TTL` as testbed-topology leakage risks; evaluate models **with and without TTL features** (similar to NSL-KDD cross-subnet generalization checks) so a classifier does not rely purely on simulated router hop counts.

4. **Co-Target Leakage (`Label` vs `Attack`):**
   - `Label` and `Attack` deterministically encode one another; never include `Label` as a feature when predicting `Attack`, or `Attack` as a feature when predicting `Label`.

5. **Extreme Numeric Scales:**
   - `SRC_TO_DST_SECOND_BYTES` (up to `1.57e15`), `DST_TO_SRC_SECOND_BYTES` (up to `2.62e14`), throughput (`up to 4.29e9`), and `DNS_TTL_ANSWER` (`up to 4.28e9`) require `log1p` scaling / robust clipping if used with neural/Autoencoder or distance-based models.
