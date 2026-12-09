# NetSentry Phase 6 Normative Specification

1. **Packet Accounting:** Every processed packet falls into exactly one class (`tcp`, `udp`, `icmp`, `icmpv6`, `ip_other`, `ip_fragment_unassociated`, `non_ip`, `malformed`, `unsupported_linktype`).
2. **Bytes & 64-bit Precision:** `captured_len_bytes` (`incl_len`) and `orig_len_bytes` (`orig_len`) are always reported separately. Ethernet FCS inclusion is unknown. 64-bit byte counters, nanosecond timestamps/durations, and 64-bit IDs use `U64String` / `Hex64` in JSON and 8-byte big-endian BLOBs in SQLite.
3. **Time Buckets:** Epoch-aligned half-open `[start, start + width)` buckets (`MAX_BUCKETS = 240`).
4. **Sessions:** Canonical key `(ip_version, protocol, vlan, discriminator, endpoint_a, endpoint_b)` + `session_index`. `unique_sessions`, `unique_flow_keys`, and `unique_host_pairs` are never conflated.
5. **Accuracy & Classification:** `accuracy` (`exact`, `lower_bound`, `estimated`, `truncated`) and `classification_method` (`header_parse`, `port_heuristic`, `payload_heuristic`, `none`) are always separate.
6. **ATT&CK & Visibility:** ATT&CK mappings mean "potentially associated with", never confirmation. Classic PCAP `capture_point` is always `"unknown"`.
