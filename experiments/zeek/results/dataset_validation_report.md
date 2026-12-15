# ThreatLens Phase C Step 3 — Zeek IoT-23 Dataset Validation Report

- **Schema Version:** `zeek_v1`
- **Extractor:** Zeek 9.0.2 JSON (`zeek -C -r capture.pcap LogAscii::use_json=T`)
- **Label Join:** Deterministic 5-tuple (orig_h, orig_p, resp_h, resp_p, proto) + timestamp <= 50ms against Stratosphere conn.log.labeled; ambiguous conflicts excluded
- **Split Strategy:** Strict capture/scenario-level split (zero shared scenarios across train/val/test)
- **Total Matched Labeled Flows:** `188,349`
- **Unmatched Flows Excluded:** `5`
- **Ambiguous Label Conflicts Excluded:** `0`

## 1. Split Distribution & Feature Deduplication

| Split | Total Rows | Benign | Malicious | Unique Feature Vectors | Within-Split Duplicates |
|---|---:|---:|---:|---:|---:|
| `train` | 17,071 | 9,986 | 7,085 | 9,897 | 7,174 (42.0%) |
| `val` | 4,643 | 4,629 | 14 | 2,311 | 2,332 (50.2%) |
| `test` | 166,635 | 6,846 | 159,789 | 46,843 | 119,792 (71.9%) |

- **Cross-split exact feature-vector overlap (`train` vs `val`):** `198` unique feature vectors
- **Cross-split exact feature-vector overlap (`train` vs `test`):** `0` unique vectors (`0` test rows — note identical `S0` scan signatures across scenarios are evaluated both with and without train-overlapping vectors in the evaluation report).

## 2. Per-Scenario Breakdown

| Scenario | Split | Device / Malware | Total | Benign | Malicious | Detailed Labels | Exact Match Rate |
|---|---|---|---:|---:|---:|---|---:|
| `CTU-Honeypot-Capture-4-1` | `train` | Philips Hue Bridge (Benign) | 452 | 452 | 0 | -:452 | 100.00% |
| `CTU-IoT-Malware-Capture-20-1` | `train` | Torii (RPi-01) | 3,209 | 3,193 | 16 | -:3193, C&C-Torii:16 | 100.00% |
| `CTU-IoT-Malware-Capture-42-1` | `train` | Trojan (RPi-04) | 4,424 | 4,418 | 6 | -:4418, C&C-FileDownload:3, FileDownload:3 | 100.00% |
| `CTU-IoT-Malware-Capture-34-1` | `train` | Mirai (RPi-02) | 8,986 | 1,923 | 7,063 | -:1923, C&C:6706, DDoS:235, PartOfAHorizontalPortScan:122 | 99.96% |
| `CTU-Honeypot-Capture-5-1` | `val` | Amazon Echo Dot (Benign) | 1,357 | 1,357 | 0 | -:1357 | 100.00% |
| `CTU-IoT-Malware-Capture-21-1` | `val` | Torii (RPi-05) | 3,286 | 3,272 | 14 | -:3272, C&C-Torii:14 | 100.00% |
| `CTU-Honeypot-Capture-7-1/Somfy-01` | `test` | Somfy Gateway (Benign) | 129 | 129 | 0 | -:129 | 99.23% |
| `CTU-IoT-Malware-Capture-8-1` | `test` | Hakai | 10,403 | 2,181 | 8,222 | -:2181, C&C:8222 | 100.00% |
| `CTU-IoT-Malware-Capture-3-1` | `test` | Muhstik | 156,103 | 4,536 | 151,567 | -:4536, Attack:5962, C&C:8, PartOfAHorizontalPortScan:145597 | 100.00% |

## 3. Missing Telemetry & Unavailable Features

- **`zeek_v1_host_window` (`60s` sliding window):** Unavailable (`0 / 188,349` rows) — Offline IoT-23 captures have ingestion_mode='historical_unrecorded' and lack collector t_ingest_utc timestamps; ZeekHostWindowAggregator strictly refuses historical timestamp fabrication.
- **`quic.log` enrichment:** `0` rows — No QUIC/HTTP3 traffic present in these 2018-2019 IoT captures.

| Feature | Missing Count | Missing Rate |
|---|---:|---:|
| `hist_has_syn` | 1,339 | 0.71% |
| `hist_has_rst` | 1,339 | 0.71% |
| `hist_has_data` | 1,339 | 0.71% |
| `tls_established` | 188,260 | 99.95% |
| `tls_resumed` | 188,260 | 99.95% |
| `tls_has_sni` | 188,260 | 99.95% |
| `tls_sni_matches_cert` | 188,269 | 99.96% |
| `x509_is_expired` | 188,260 | 99.95% |
| `duration_sec` | 87,120 | 46.25% |
| `orig_payload_bytes` | 87,120 | 46.25% |
| `resp_payload_bytes` | 87,120 | 46.25% |
| `orig_bytes_per_pkt` | 20 | 0.01% |
| `resp_to_orig_pkt_ratio` | 20 | 0.01% |
| `resp_to_orig_ip_byte_ratio` | 20 | 0.01% |
| `dns_uid_min_ttl` | 185,959 | 98.73% |
| `dns_uid_mean_rtt_sec` | 186,121 | 98.82% |
| `x509_valid_days` | 188,260 | 99.95% |
| `x509_san_count` | 188,260 | 99.95% |
| `history_len` | 1,339 | 0.71% |
| `dns_uid_unanswered_count` | 183,204 | 97.27% |
| `dns_uid_unanswered_rate` | 183,204 | 97.27% |
| `dns_uid_nxdomain_count` | 183,204 | 97.27% |
| `dns_uid_nxdomain_rate` | 183,204 | 97.27% |
| `dns_uid_noerror_count` | 183,204 | 97.27% |
| `dns_uid_answered_query_count` | 183,204 | 97.27% |
| `dns_uid_mean_answer_count` | 184,516 | 97.96% |
| `dns_uid_max_answer_count` | 184,516 | 97.96% |
| `dns_uid_mean_query_len` | 183,204 | 97.27% |
| `dns_uid_mean_query_entropy` | 183,204 | 97.27% |
| `dns_uid_max_query_entropy` | 183,204 | 97.27% |
| `x509_key_length` | 188,260 | 99.95% |
