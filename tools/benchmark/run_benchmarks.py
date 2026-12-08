#!/usr/bin/env python3
"""
NetSentry Phase 4 Benchmark Harness.
Generates deterministic PCAPs in /tmp/netsentry_bench/, runs the real compiled
dpi_engine across worker counts (1, 2, 4, 8), verifies deterministic JSON output,
and writes benchmark_results/benchmark_results.json and .csv.
"""
import argparse
import csv
import json
import os
import platform
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
import generate_netsentry_pcap as gen  # noqa: E402


def generate_dataset(path: str, target_packets: int, profile: str, seed: int) -> int:
    pb = gen.PcapBuilder()
    t0 = gen.BASE_TS_SEC * 1_000_000
    for i in range(target_packets):
        ts = t0 + i * 100
        if profile == "high_flow":
            src = f"10.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{1 + (i % 250)}"
            dst = f"198.51.100.{1 + (i % 200)}"
            pb.add_tcp(ts, src, dst, 30000 + (i % 30000), 80 + (i % 20), 0x02)
        elif profile == "heavy_flow":
            pb.add_tcp(ts, "10.0.0.10", "93.184.216.34", 44444, 443, 0x10, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        else:  # mixed
            src = f"10.0.{1 + (i % 10)}.{1 + (i % 50)}"
            dst = f"93.184.216.{1 + (i % 20)}"
            pb.add_tcp(ts, src, dst, 40000 + (i % 1000), 443, 0x02)
    return pb.write(path)


def main() -> None:
    parser = argparse.ArgumentParser(description="NetSentry Phase 4 Benchmark Harness")
    parser.add_argument("--engine", default="build/dpi_engine")
    parser.add_argument("--config", default="config/netsentry_rules.conf")
    parser.add_argument("--sizes", nargs="+", type=int, default=[10000, 50000, 100000])
    parser.add_argument("--workers", nargs="+", type=int, default=[1, 2, 4, 8])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    tmp_dir = "/tmp/netsentry_bench"
    os.makedirs(tmp_dir, exist_ok=True)
    os.makedirs("benchmark_results", exist_ok=True)

    git_commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    results = []

    for size in args.sizes:
        for profile in ["mixed", "high_flow", "heavy_flow"]:
            pcap_path = os.path.join(tmp_dir, f"bench_{profile}_{size}.pcap")
            actual_pkts = generate_dataset(pcap_path, size, profile, args.seed)
            baseline_time_1w = None
            baseline_json = None

            for w in args.workers:
                out_pcap = os.path.join(tmp_dir, f"out_{profile}_{size}_w{w}.pcap")
                json_out = os.path.join(tmp_dir, f"rep_{profile}_{size}_w{w}.json")
                bench_out = os.path.join(tmp_dir, f"wrk_{profile}_{size}_w{w}.json")
                cmd = [
                    args.engine, pcap_path, out_pcap,
                    "--config", args.config,
                    "--workers", str(w),
                    "--json-out", json_out,
                    "--bench-out", bench_out,
                ]
                # 1 warm-up
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

                durations = []
                for _ in range(args.runs):
                    t_start = time.perf_counter()
                    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                    durations.append(time.perf_counter() - t_start)

                med = statistics.median(durations)
                if w == 1:
                    baseline_time_1w = med
                speedup = (baseline_time_1w / med) if (baseline_time_1w and med > 0) else 1.0
                efficiency = speedup / w

                with open(bench_out, "r", encoding="utf-8") as bf:
                    wcounts = json.load(bf)["workerPacketCounts"]
                avg_w = (sum(wcounts) / len(wcounts)) if wcounts else 0.0
                imbalance = (max(wcounts) / avg_w) if avg_w > 0 else 0.0

                with open(json_out, "r", encoding="utf-8") as jf:
                    jtxt = jf.read()
                if baseline_json is None:
                    baseline_json = jtxt
                det_match = (jtxt == baseline_json)

                row = {
                    "dataset": f"{profile}_{size}",
                    "profile": profile,
                    "packets": actual_pkts,
                    "workers": w,
                    "runs": args.runs,
                    "durations_s": [round(x, 6) for x in durations],
                    "median_s": round(med, 6),
                    "min_s": round(min(durations), 6),
                    "max_s": round(max(durations), 6),
                    "packets_per_second": round(actual_pkts / med, 2),
                    "speedup": round(speedup, 4),
                    "efficiency": round(efficiency, 4),
                    "worker_counts": wcounts,
                    "imbalance_ratio": round(imbalance, 4),
                    "deterministic_json_match": det_match,
                }
                results.append(row)
                print(f"{profile}_{size} w={w}: med={med:.4f}s pps={row['packets_per_second']:.0f} speedup={speedup:.2f}x imb={imbalance:.2f} det={det_match}")

    report = {
        "benchmarkFormatVersion": "1.0.0",
        "project": "NetSentry",
        "gitCommit": git_commit,
        "os": platform.system(),
        "arch": platform.machine(),
        "logicalProcessors": os.cpu_count(),
        "seed": args.seed,
        "warmupRuns": 1,
        "measuredRuns": args.runs,
        "results": results,
    }
    with open("benchmark_results/benchmark_results.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    with open("benchmark_results/benchmark_results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "dataset", "profile", "packets", "workers", "median_s", "min_s", "max_s",
            "packets_per_second", "speedup", "efficiency", "imbalance_ratio", "deterministic_json_match"
        ])
        writer.writeheader()
        for r in results:
            writer.writerow({k: r[k] for k in writer.fieldnames})


if __name__ == "__main__":
    main()
