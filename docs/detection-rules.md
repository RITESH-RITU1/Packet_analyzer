# NetSentry Detection Rules & Semantics

## 1. Event Time, Capture Order & Window Semantics
- **Capture Order:** Every PCAP record is assigned a 1-based `frame_number` in exact file read order.
- **Late Events:** In capture order, `late_events` increments whenever `timestamp_us < high_water_ts - (out_of_order_tolerance_ms * 1000)`. Late packets are never dropped.
- **Deterministic Merge Order:** Before rule evaluation, events are sorted by `(timestamp_us, frame_number)`.
- **Flow IDs:** Assigned deterministically by first-seen canonical 5-tuple in capture order, independent of worker count.
- **Windows:** Fixed epoch-aligned half-open `[window_start, window_end)` where `window_start = (ts_us / window_us) * window_us`.

## 2. Rule Specifications & Threshold Rationale

| Rule | Parameter | Default | Unit | Comparison | Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `port_scan` | `unique_ports_threshold` | `30` | unique ports | `observed >= threshold` | Separates typical browsing from horizontal/vertical scans |
| `port_scan` | `unique_hosts_threshold` | `10` | unique hosts | `observed >= threshold` | Detects host-sweep scans |
| `port_scan` | `window_seconds` | `60` | seconds | `[ws, ws+60s)` | Standard 1-minute scan aggregation window |
| `traffic_spike` | `bucket_seconds` | `10` | seconds | `[bs, bs+10s)` | Captures short-lived traffic bursts |
| `traffic_spike` | `spike_multiplier` | `5.0` | MAD scale | `observed >= max(min, med + 5*1.4826*MAD)` | Robust outlier detection; `OR` across packets/bytes/new_flows |
| `dns_anomaly` | `entropy_threshold` | `3.5` | bits/char | `entropy >= 3.5` (len >= 12) | Shannon entropy over normalized lowercase alphanumeric label |
| `dns_anomaly` | `nxdomain_ratio_threshold` | `0.5` | ratio `[0,1]` | `ratio >= 0.5` (matched >= 5) | High NXDOMAIN rate indicates DGA or misconfiguration |
| `connection_burst` | `new_flows_threshold` | `40` | new flows | `flows >= 40 && dsts >= 15` | Requires both high flow rate and destination diversity |
| `beaconing` | `maximum_cv` | `0.15` | `stddev/mean` | `cv <= 0.15` | Low coefficient of variation over `>= 6` connections (`>= 60s`) |
| `unusual_outbound` | `minimum_bytes_threshold` | `1000000` | bytes | `bytes >= 1000000` | Evaluated only when `internal_cidrs` is configured |

## 3. Known Limitations
- **IPv4 Only:** IPv6 is not yet parsed by `PacketParser`.
- **DNS over TCP:** Not parsed in Phase 2 (`UNAVAILABLE`).
- **Legitimate Periodic Traffic:** NTP/keep-alives (Scenario G) trigger `BEACONING` unless annotated via `benign_destinations` (`KNOWN_LIMITATION`).
- **Baseline Context:** Single-PCAP baselines cannot distinguish scheduled bulk transfers without prior context.
