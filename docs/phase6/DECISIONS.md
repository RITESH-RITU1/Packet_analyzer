# Phase 6 Architectural Decisions

1. **Schema Versioning (`1.0.0` -> `1.1.0`):** Additive optional fields (`accuracy_summary`, `capture_context`, `limits`, `attack_framework`, `top_talkers`, `protocol_breakdown`, `session_stats`, plus optional `attack` on alerts) bump minor version to `1.1.0` while keeping Phase 5 `1.0.0` reports valid.
2. **64-bit Precision (`U64String` & `Hex64`):** Byte counters, nanosecond timestamps/durations, and 64-bit IDs serialize as `U64String` (`^(0|[1-9][0-9]*)$`, max 20 digits) / `Hex64` (16 lowercase hex chars) in JSON, Pydantic, and Zod, and use `BigInt` in TypeScript. In SQLite, unsigned 64-bit values are stored as 8-byte fixed-width big-endian BLOBs so all 64 bits and unsigned `ORDER BY` are preserved.
3. **Session Identity & Overflow Guard:** Canonical key `(ip_version, protocol, vlan, discriminator, endpoint_a, endpoint_b)` + `session_index` (u32 big-endian with explicit overflow guard).
4. **TCP Tuple-Reuse Attribution:** Deterministic capture-order attribution; late packets after close stay in the old session.
5. **Local Dev Launcher:** `Makefile` targets (`make dev`, `make status`, `make stop`, `make verify`) with PID tracking and port-conflict detection.
