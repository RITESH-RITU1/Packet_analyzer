# NetSentry Phase 4 Performance Benchmarks

## Environment & Methodology
- **OS / Arch:** macOS (`arm64`), AppleClang `21.0.0`, C++17 (`-DCMAKE_BUILD_TYPE=Release`)
- **Harness:** `tools/benchmark/run_benchmarks.py` executing `build/dpi_engine`
- **Runs:** 1 warm-up + 5 measured runs per `(dataset, workers)` configuration (median reported)
- **Datasets:** `mixed`, `high_flow`, and `heavy_flow` at `10,000`, `50,000`, and `100,000` packets (`seed=42`)
- **Worker Counts:** `1, 2, 4, 8` (`--workers <N>`)

## Measured Results (100,000 Packets)

| Dataset | Workers | Median (s) | Packets/sec | Speedup | Efficiency | Imbalance Ratio | Deterministic JSON |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `mixed_100000` | 1 | 0.9057 | 110,411 | 1.00x | 1.000 | 1.00 | `true` |
| `mixed_100000` | 2 | 0.8988 | 111,264 | 1.01x | 0.504 | 1.04 | `true` |
| `mixed_100000` | 4 | 0.8875 | 112,678 | 1.02x | 0.255 | 1.05 | `true` |
| `mixed_100000` | 8 | 0.8787 | 113,807 | 1.03x | 0.129 | 1.10 | `true` |
| `high_flow_100000` | 1 | 0.9649 | 103,640 | 1.00x | 1.000 | 1.00 | `true` |
| `high_flow_100000` | 8 | 0.9411 | 106,261 | 1.03x | 0.128 | 1.02 | `true` |
| `heavy_flow_100000` | 1 | 0.9061 | 110,365 | 1.00x | 1.000 | 1.00 | `true` |
| `heavy_flow_100000` | 8 | 0.9017 | 110,897 | 1.00x | 0.125 | 8.00 | `true` |

## Bottlenecks & Conclusions
- **Worker Distribution:** On `high_flow_100000`, `imbalance_ratio` is `1.02` at 8 workers, confirming uniform hash-based distribution. On `heavy_flow_100000` (single 5-tuple), `imbalance_ratio` equals `N` (`8.00` at 8 workers) due to intentional flow affinity.
- **Scaling:** End-to-end speedup is `1.03x` at 8 workers because single-threaded PCAP reading, output PCAP writing, process startup, and central `DetectionEngine::finalize()` dominate the ~0.9s runtime.
- **Determinism:** 100% of runs produced byte-identical `--json-out` reports across 1, 2, 4, and 8 workers.
