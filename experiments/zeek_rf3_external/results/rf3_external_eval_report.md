# RF_3 Independent Generalization Experiment (Unseen IoT-23 Captures)

**Model Audited:** `RF_3_flow_no_any_port` (`n_estimators=150`, `max_depth=24`, `min_samples_leaf=3`, `class_weight="balanced_subsample"`, 60 raw `zeek_v1` flow features without ports or host windows, trained strictly on original `data/raw/iot23` `train` split).  
**Frozen Threshold:** `0.80` (verified exact parity with saved `val` CM `[4629, 0, 5, 9]` and original `test` CM `[6846, 0, 6190, 153599]`; **zero retraining or threshold tuning**).

## 1. Investigation of Remaining Unseen IoT-23 Captures

Inspecting all 14 unseen IoT-23 malware scenarios (`IndividualScenarios/` directory, `README.md`, official Stratosphere tables, and streaming `conn.log.labeled` checks):

- **Additional SSH brute-force captures:** **None identified among unseen scenarios.** Within the full IoT-23 dataset, `CTU-IoT-Malware-Capture-3-1` (Muhstik, already in `test`) is the scenario with sustained malicious SSH brute-force traffic (`5,818` `ssh` flows). Across the unseen captures streamed in full (`44-1`, `1-1`, `60-1`, `48-1`), `48-1` contained only `1` port-22/ssh flow and `1-1` had `314` lines matching `\t22\t` or `\tssh\t` (benign UDP/22 plus 21-25 byte/packet/TCP port-23 `SF` records containing literal column value `22`, zero SSH brute-force attacks).
- **Selected independent captures with non-SYN attack traffic & diverse `S0` benign traffic:**
  1. **`CTU-IoT-Malware-Capture-1-1` (`Hide and Seek`, 139.2 MB PCAP, 1,008,748 Zeek flows):** Contains `526,600` TCP `S0` port-scan flows, **`12,873` non-SYN malicious flows** (`12,865` non-`S0` `PartOfAHorizontalPortScan` over Telnet `23/2323` and HTTP `8080` in `SF`/`REJ`/`RSTR`/`RSTO`/`S1`/`S2` states + `8` UDP `C&C` flows), and **`469,275` Benign flows** including **`43,005` benign TCP `S0` flows**.
  2. **`CTU-IoT-Malware-Capture-48-1` (`Mirai`, 1.17 GB PCAP, 3,393,278 Zeek flows extracted):** Contains `3,385,961` TCP `S0` scan flows (`PartOfAHorizontalPortScan` + `C&C-PartOfAHorizontalPortScan`), **`3,590` non-SYN malicious flows** (`2,745` matched `Attack` on port 23 across `REJ`/`RSTO`/`RSTR`/`SF`/`S1`/`S2`/`RSTOS0`, `834` `C&C-HeartBeat-Attack`, `11` HTTP `C&C-HeartBeat-FileDownload`), and **`2,889` matched Benign flows** (`ICMP`, `UDP`, `TCP RSTOS0`).
  - *(Note: `44-1` has 237 flows—211 Benign, 14 `C&C`, 11 HTTP `C&C-FileDownload`, 1 UDP `DDoS`—but its 1.7 GB PCAP was not needed after `1-1` + `48-1` already covered 16,463 matched non-SYN attack flows and 4.4M total flows.)*

## 2. Overall Results at Frozen Threshold `0.80`

| Capture | Matched Flows (Ben / Mal) | TN | FP | FN | TP | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`1-1` (Hide and Seek)** | 1,005,376 (465,903 / 539,473) | 422,934 | 42,969 | 13,188 | 526,285 | 92.45% | 97.56% | 94.94% | **9.22%** | 0.9493 | 0.9229 |
| **`48-1` (Mirai)** | 3,392,440 (2,889 / 3,389,551) | 2,889 | 0 | 2,190,724 | 1,198,827 | 100.00% | **35.37%** | 52.25% | 0.00% | 0.9995 | 1.0000 |

*(Unmatched flows during Zeek-9.0.2-to-`conn.log.labeled` alignment: `3,372` / `1,008,748` (`0.33%`) in `1-1`; `838` / `3,393,278` (`0.025%`) in `48-1`; `0` ambiguous label conflicts.)*

## 3. SYN-Scan vs. Non-SYN Separation (`@ 0.80`)

| Capture | Slice | Support | Confusion Counts | Recall | FPR | Precision (vs Scenario Benign) |
|---|---|---:|---|---:|---:|---:|
| **`1-1`** | **Malicious SYN-scan (`tcp+S0`)** | 526,600 | `TP=526,285, FN=315` | **99.94%** | — | 92.45% |
| **`1-1`** | **Malicious Non-SYN** | 12,873 | `TP=0, FN=12,873` | **0.00%** | — | 0.00% |
| **`1-1`** | Benign (`S0_tcp`) | 43,005 | `TN=36, FP=42,969` | — | **99.92%** | — |
| **`1-1`** | Benign (`non_S0_tcp`) | 422,898 | `TN=422,898, FP=0` | — | 0.00% | — |
| **`48-1`** | **Malicious SYN-scan (`tcp+S0`)** | 3,385,961 | `TP=1,198,827, FN=2,187,134` | **35.41%** | — | 100.00% |
| **`48-1`** | **Malicious Non-SYN** | 3,590 | `TP=0, FN=3,590` | **0.00%** | — | N/A (`TP=0, FP=0`) |
| **`48-1`** | Benign (`non_S0_tcp`, 0 `S0_tcp`) | 2,889 | `TN=2,889, FP=0` | — | 0.00% | — |

## 4. Per-Attack Summary (`@ 0.80`)

- **`1-1` (`Benign`: `TN=422,934, FP=42,969, FPR=9.22%`):**
  - `PartOfAHorizontalPortScan` (`539,465`): `TP=526,285, FN=13,180`, Recall `97.56%`, Precision `92.45%` (`526,285/526,600` on `tcp+S0`, **`0/12,865` = `0.00%`** on non-`S0` `SF`/`REJ`/`RSTR`/`http`/`udp`).
  - `C&C` (`8` UDP `S0`): `TP=0, FN=8`, Recall `0.00%`.
- **`48-1` (`Benign`: `TN=2,889, FP=0, FPR=0.00%`):**
  - `PartOfAHorizontalPortScan` (`3,385,074` `tcp+S0`): `TP=1,198,585, FN=2,186,489`, Recall `35.41%`, Precision `100.00%`.
  - `C&C-PartOfAHorizontalPortScan` (`887` `tcp+S0`): `TP=242, FN=645`, Recall `27.28%`, Precision `100.00%`.
  - `Attack` (`2,745` TCP port 23 `REJ`/`RSTO`/`RSTR`/`SF`/`S1`/`S2`/`RSTOS0`): `TP=0, FN=2,745`, Recall **`0.00%`**.
  - `C&C-HeartBeat-Attack` (`834` TCP port 23 `REJ`/`RSTR`): `TP=0, FN=834`, Recall **`0.00%`**.
  - `C&C-HeartBeat-FileDownload` (`11` HTTP `SF`): `TP=0, FN=11`, Recall **`0.00%`**.

## 5. Diagnostic Takeaways

1. **Zero generalization to non-SYN attacks (`0 / 16,463`):** `RF_3` at threshold `0.80` missed every non-SYN malicious flow in both unseen captures (Telnet brute-force/payloads, HTTP C&C file downloads, `Attack`, `C&C-HeartBeat-Attack`, `UDP C&C`).
2. **`0%` FPR did not generalize to benign `S0 TCP` traffic:** In `1-1`, `42,964` of the `43,005` benign `tcp S0` flows were 1-pkt `60 B` (`28,564`) or 3-pkt `180 B` (`14,400`) unanswered TCP SYNs—identical at single-flow level to SYN scans—causing **`99.92%` FPR (`42,969 / 43,005`)** on benign `S0 TCP` (`9.22%` overall capture FPR).
3. **High `0.80` threshold fragility on shifted SYN scans:** In `48-1`, Mirai predominantly sent 2-packet `120 B` `S0` SYN bursts (`duration ~ 1–11 µs`) instead of the training capture's `{1, 3}`-packet bursts, dropping SYN-scan recall at `0.80` to **`35.41%`** despite `ROC-AUC = 0.9995`.
