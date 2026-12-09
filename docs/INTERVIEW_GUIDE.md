# NetSentry Interview Guide

- **Why C++17 + FastAPI + Next.js?** C++17 handles line-rate PCAP parsing, canonical flow tracking, and deterministic rule evaluation; FastAPI provides schema-validated orchestration and SQLite persistence; Next.js renders explainable evidence without client-side recomputation.
- **Why Deterministic Merge?** Fast-path workers process packets in parallel by canonical 5-tuple hash, but source-level rules (port scan, DNS anomaly, beaconing) aggregate across flows. Merging immutable `DetectionEvent`s by `(timestamp_us, frame_number)` guarantees identical alerts across 1, 2, 4, and 8 workers.
- **Why `U64String` & `BigInt`?** Hostile PCAPs can report `orig_len` near `2^32`, summing past `2^53` (JavaScript `Number.MAX_SAFE_INTEGER`). Serializing 64-bit counters as decimal strings preserves exactness end-to-end.
- **Honesty & Visibility:** Classic PCAPs do not record whether the capture was taken on a physical or VPN/tunnel interface (`capture_point: unknown`). ATT&CK tags mean "potentially associated with", never confirmation.
