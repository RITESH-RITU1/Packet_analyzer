# Phase 6 Discovery (`Gate 0`)

- **Branch:** `netsentry/dev` (HEAD `1210ff5`)
- **Root `dpi_engine` SHA-256:** `c6afc6ffa33a0e0d66315b71f1beb00045b649eb074fdf357cf5f78372097944`
- **Toolchain:** AppleClang 21.0.0, CMake 4.5.1, Python 3.13.5, Node v24.21.0, npm 11.19.0
- **macOS `dataless` hazard:** Detected under `~/Documents` and hydrated via `cat FILE > /dev/null`.
- **Engine architecture:** `DPIEngine` reads classic PCAP (`0xa1b2c3d4` / `0xd4c3b2a1`), `PacketParser` parses Ethernet + IPv4 + TCP/UDP, `LBManager` dispatches by canonical `FiveTupleHash` to `FastPathProcessor` workers, `DetectionEngine` merges `DetectionEvent`s by `(timestamp_us, frame_number)` and evaluates 6 rules.
- **Schema & Contracts:** Phase 3 `schema/engine-output.schema.json` (`1.0.0`), `backend/schemas/engine_output.py`, `frontend/types/engine-output.ts`.
- **Legacy Alert Fields:** Preserved verbatim (`alertId`, `fingerprint`, `type`, `severity`, `ruleName`, `timestampUs`, `windowStartUs`, `windowEndUs`, `srcIp`, `dstIp`, `threshold`, `observedValue`, `confidence`, `explanation`, `wiresharkFilter`, `allowlisted`, `allowlistEntry`, `detectionSource`, `evidence`).
