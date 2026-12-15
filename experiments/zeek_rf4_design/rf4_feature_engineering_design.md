# ThreatLens — `RF_4` Feature Engineering & Validation Design

**Scope:** Design-only specification for a future Zeek Random Forest (`RF_4`). No models were trained, no thresholds modified, and no production files or artifacts (`ml/artifacts/`, `ml/zeek/artifacts/`, `backend/`, `dashboard/`, `data/`) were changed.

---

## 1. Root-Cause Diagnosis of `RF_3` Failure Modes

| Observed Failure | Verified Root Cause |
|---|---|
| **`0.00%` recall on non-SYN attacks** (`0/12,873` in `1-1`, `0/3,590` in `48-1`, `0/5,818` SSH in `3-1`) | **1. Training skew:** `RF_3` uses `scenario_balanced_weights=False`, so `99.69%` of malicious training rows (`7,063 / 7,085`) come from `34-1` Mirai (predominantly `60 B/pkt` `tcp` `S0` SYN scans). Zero `Attack` brute-force or `C&C-HeartBeat-Attack` (`REJ`/`SF`/`RSTR`) flows exist in training.<br>**2. Single-flow indistinguishability + `0.80` cutoff:** With ports stripped (`port_mode="no_ports"`) and threshold pushed to `0.80` (solely to clear Echo `5-1`'s `p_benign_max = 0.7997`), multi-packet `SF`/`REJ`/`RSTR` brute-force or HTTP C&C flows look like ordinary single connections and score well below `0.80`. |
| **`99.92%` FPR on benign `S0` TCP** (`42,969 / 43,005` in `1-1`; `9.22%` capture FPR) | **Single-flow ambiguity:** `42,964` of `1-1`'s `43,005` benign `tcp` `S0` flows are 1-pkt `60 B` (`28,564`) or 3-pkt `180 B` (`14,400`) unanswered TCP SYNs (`service="unknown"`, `history="S"`). Without host-level sweep/fan-out context, they are feature-identical to `S0` SYN scans. (`RF_3`'s prior `0%` test FPR only held because `Somfy-01`, `3-1`, and `8-1` lacked `60 B/pkt tcp S0` benign traffic.) |
| **Fragility on shifted SYN scans & `local_*` proxies** (`35.41%` recall on `48-1` at `0.80`) | `48-1` scans use `2`-pkt `120 B` bursts (`duration ~ 1–11 µs`) rather than training's `{1, 3}`-pkt bursts, pushing ~65% below `0.80`. Additionally, `RF_3` retains `local_orig` (`100% True` in train/val) and `local_resp` (`100% False` for train/val malicious), which are lab-topology proxies. |
| **Why `RF_7` (`flow + window`) failed previously** (`0%` Hakai, `28.5%` `3-1` FPR) | `RF_7` leaned on raw scale features (`win_mean_duration_sec` #1 importance `0.0751`, unbounded counts) that overfit Echo/Torii rates, suffered **mixed-host bleed** (same RPi `src_ip` emits benign NTP/DNS alongside attacks in the same 60s window), and retained `dst_port_bucket`. |

---

## 2. Proposed `RF_4` Behavioural Feature Set (No Ports, No Raw IPs, No Lab Proxies)

All features extend the `zeek_v1` schema ([zeek/schemas.py](file:///Users/chalasanilokesh/Desktop/ThreatLens/zeek/schemas.py), [zeek/windowing.py](file:///Users/chalasanilokesh/Desktop/ThreatLens/zeek/windowing.py)) with **nullable missingness preserved** (`None` + explicit indicators, never silent zero-fill).

### A. Flow-Level Behavioural Features (Derived from Existing `ParsedConnRecord` / `ZeekFlowFeatures`)

| Feature | Definition & Missingness | Weakness Addressed |
|---|---|---|
| **Keep `zeek_v1` core (minus `dst_port`, `dst_port_bucket`, `orig_port_bucket`, `local_orig`, `local_resp`)** | Protocol (`proto`, `ip_proto`), `service`, `service_identified`, `conn_state`, `has_history`, `history_len`, `hist_has_syn/rst/data`, `duration_sec`/`_missing`, `orig_bytes_per_pkt`, pkt/byte ratios, DNS/SSL/QUIC/X.509 enrichments. | Eliminates port memorization (`RF_1`) and capture-topology `local_orig`/`local_resp` leakage. |
| `resp_bytes_per_pkt` | `resp_ip_bytes / resp_pkts` (`None` if `resp_pkts` is `0`/missing or `resp_ip_bytes` missing). | Separates empty SYN/`REJ` probes (`0` or `RST` header-only) from HTTP/SSH/Telnet payload exchanges. |
| `orig_payload_share`, `resp_payload_share` | `orig_payload_bytes / orig_ip_bytes` and `resp_payload_bytes / resp_ip_bytes` (`None` when `conn_payload_telemetry_missing` or IP bytes `<= 0`). | Scale-invariant indicator of actual application payload vs control/header-only packets (`40–60 B` SYN/RST). |
| `byte_asymmetry` | `(orig_ip_bytes - resp_ip_bytes) / (orig_ip_bytes + resp_ip_bytes)` in `[-1, 1]` (`None` if either missing or sum `0`). | Separates symmetric/interactive logins (`SSH`/`Telnet` `SF`) and inbound `FileDownload` (`< 0`) from 1-way outbound floods (`+1`). |
| `hist_has_fin`, `hist_has_ack`, `hist_bidi_data` | Booleans (nullable when `history` missing) from `ParsedConnRecord.history`: presence of `f`/`F`, `h`/`a`, and both `d` and `D`. | Distinguishes established brute-force / C&C exchanges (`ShAdDaFf`) from half-open scans (`S`) and benign unanswered retries. |
| `orig_pkt_rate` | `orig_pkts / max(duration_sec, 1e-4)` (`None` when `duration_missing` or `orig_pkts` missing). | Captures microsecond automated bursts (`Attack`/`PortScan`) vs paced human/heartbeat traffic. |

### B. Host-Window Behavioural Features (60s Sliding `(capture_session_id, src_ip)`)

To prevent `RF_7`'s rate-scale overfitting and mixed-host bleed, `RF_4` replaces raw unbounded volume reliance with **scale-invariant concentration/fan-out ratios** plus **flow-to-window consistency checks**:

| Feature Group | Specific Features | How It Fixes Benign `S0` & Non-SYN Attacks |
|---|---|---|
| **Existing `zeek_v1_host_window` ratios** | `win_s0_rate`, `win_rej_rst_rate`, `win_sf_rate`, `win_failed_conn_rate`, `win_tcp_ratio`, `win_udp_ratio`, `win_icmp_ratio`, `win_unknown_service_ratio`, `win_dns_nxdomain_rate`, `win_dns_unanswered_rate`, `win_tls_unestablished_rate`, `win_is_partial` | Captures burst failure rates (`REJ`/`RST` for `48-1` `Attack` and `1-1` Telnet `REJ`) and `S0` scan dominance (`1-1` benign `S0` isolated flows stay low-count/low-fan-out unless on an infected sweeper). |
| **Sweep vs. Targeted Geometry (NEW)** | `win_dst_ip_fanout_ratio` (`unique_dst_ip / flow_count`), `win_dst_tuple_fanout_ratio`, `win_ip_to_port_ratio` (`unique_dst_ip / max(unique_dst_port, 1)`), `win_max_same_dst_ip_share`, `win_max_same_dst_tuple_share` | **Horizontal SYN/Telnet sweep (`1-1`, `34-1`):** `dst_ip_fanout ≈ 1.0`, `ip_to_port >> 1`.<br>**Targeted SSH/Telnet brute force (`3-1`, `48-1`) & C&C heartbeat:** low `dst_ip_fanout`, **high `max_same_dst_tuple_share`** without exposing any IP or port! |
| **DNS-Before-Connect Context (NEW)** | `win_dns_per_flow_ratio` (`win_dns_query_count / win_flow_count`), preserved alongside `win_dns_empty` | Normal applications usually issue DNS queries alongside connections; automated worm sweeps & raw-IP brute-force/C&C bursts typically have near-zero DNS-per-flow. |
| **Mixed-Host Bleed Guard (NEW)** | `flow_matches_win_dominant_proto` (bool), `win_same_proto_failed_rate` (failed rate restricted to flows matching this flow's `proto`), `win_same_state_count` | Stops a benign `udp`/`ntp`/`dns` flow emitted by an infected IoT host during an active `tcp` `S0`/`REJ` attack from inheriting TCP failure/scan suspicion! |
| **Excluded vs. `RF_7`** | Drop `win_mean_duration_sec` and raw unbounded byte sums (or treat strictly as secondary ablation) | Prevents `RF_7`-style duration/volume threshold overfitting between quiet (`Torii`) and noisy (`Hakai`) captures. |

---

## 3. Causal Live Windows vs. Non-Causal Historical Offline Windows

1. **Live Production Path (`zeek/windowing.py`):**
   - `ZeekHostWindowAggregator` MUST continue operating strictly over the closed collector **ingestion-time** interval `[window_end_utc - 60s, window_end_utc]` sorted by `_sort_key_by_ingest` (`t_ingest_utc`), scoped by `(capture_session_id, src_ip)`, bounded by LRU/per-host limits, and rejecting `historical_unrecorded` records without `t_ingest_utc`.
   - New window behavioural ratios (`win_dst_ip_fanout_ratio`, `win_max_same_dst_tuple_share`, `win_same_proto_failed_rate`, etc.) are computed purely inside `evaluate_for_conn()` from the exact causal ingestion window snapshot at `t_predict_utc`.
2. **Offline Experiment Path (`experiments/zeek_generalization/historical_windows.py`):**
   - Because IoT-23 PCAP captures lack collector `t_ingest_utc`, offline training/evaluation uses `ts_utc` sliding windows explicitly tagged **`window_time_basis = "historical_capture_ts_non_causal"`** (never fabricating `t_ingest_utc`).
   - **Close-time sensitivity test (recommended for `RF_4` ablation):** Because Zeek emits `conn.log` on connection *termination* (`ts_utc + duration_sec` when `duration` is present) rather than start `ts_utc`, offline robustness checks should compare `ts_utc` windows against `t_close_est_utc` windows on captures with long-lived `SF` sessions so `RF_4` does not depend on future-leaking start timestamps!

---

## 4. Strict Leakage Prevention Controls

- **Identifier & Label Exclusion:** Extend `ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS` ([ml/zeek/preprocessing.py](file:///Users/chalasanilokesh/Desktop/ThreatLens/ml/zeek/preprocessing.py#L106-L123)) so `flow_uid`, `uid`, `src_ip`, `dst_ip`, `capture_session_id`, `scenario_id`, `split`, `binary_label`, `detailed_label`, `device_or_family`, `ts_utc`, `t_close_est_utc`, `t_ingest_utc`, `t_predict_utc`, `window_time_basis`, `dst_port`, `orig_port`, `dst_port_bucket`, and `orig_port_bucket` can never enter the feature matrix (enforced by assertion prior to `fit`).
- **Anonymous Window Aggregation:** Destination IPs and ports are only used in-memory per window to compute cardinalities and max-share fractions, then dropped.
- **Fit/Tune Isolation:** Imputers, missing indicators, and encoders (`SimpleImputer`, `OneHotEncoder`) fit on training captures only; hyperparameter selection and threshold tuning run on validation captures only.

---

## 5. Scenario-Level Training & Validation Strategy (Fixing the `14`-Positive Val Bottleneck)

1. **Do NOT train or tune on held-out blind test captures:**
   - **Reserve as untouched final test set:** `Somfy-01` (Benign), `3-1` (Muhstik: SSH brute force + SYN scan + Benign), `8-1` (Hakai), and add an untouched unseen non-SYN/diverse malware capture such as **`CTU-IoT-Malware-Capture-44-1`** (`C&C`, HTTP `C&C-FileDownload`, `DDoS`, `0` port scans) and/or **`CTU-IoT-Malware-Capture-7-1`** (`Okiru` + `DDoS` + `C&C-HeartBeat`) or **`39-1`** (`IRCBot` `Attack` + `C&C`).
   - *(Note on test hygiene: because `1-1` and `48-1` were inspected in the `RF_3` external audit, if they are promoted into development/training to supply benign `S0 TCP` and non-SYN `Attack` examples, they must be retired from the blind external test set.)*
2. **Development Set (Scenario-Grouped Cross-Validation):**
   - Combine development benign (`4-1` Hue, `5-1` Echo, `1-1` benign `S0 TCP` if promoted) and multi-mechanism malware captures (`34-1` Mirai, `20-1` & `21-1` Torii, `42-1` Trojan, `48-1` Mirai `Attack` + `FileDownload` if promoted) using **`StratifiedGroupKFold` / Leave-One-Scenario-Out CV grouped strictly by `scenario_id`** (eliminating the `14`-positive single-scenario `val` bottleneck).
3. **Cap Flood Dominance + Weight Attack Diversity:**
   - Cap massive `PartOfAHorizontalPortScan` captures (e.g. max `10,000–25,000` stratified scan flows per scenario during training, retaining **all** rare non-SYN `Attack`, `C&C*`, `FileDownload`, `DDoS`, and benign `S0 TCP` examples) and apply capped scenario-class sample weights so non-SYN attacks are not drowned out 500:1 by `S0` floods.
4. **Threshold Selection & Evaluation Criteria:**
   - Select threshold on out-of-fold scenario validation targeting **worst-case benign scenario `FPR <= 2%`** (explicitly including `benign_s0_tcp`!) while maximizing **macro recall across SYN-scan AND non-SYN attack subtypes** (`Attack`, `C&C*`, `SSH`/`Telnet`, `FileDownload`).
   - Always report **flow-only vs. flow+window** ablations side by side, separating `Malicious SYN-scan`, `Malicious Non-SYN`, `Benign S0_tcp`, and `Benign other`.
