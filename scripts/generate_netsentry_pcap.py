#!/usr/bin/env python3
"""
Deterministic synthetic PCAP generator for NetSentry Phase 2.
Uses Python standard library only. No root, no network access.
"""
import argparse
import json
import os
import random
import socket
import struct
from typing import List, Tuple


GENERATOR_VERSION = "1.0.0"
DATASET_VERSION = "1.0.0"
BASE_TS_SEC = 1700000000  # 2023-11-14T22:13:20Z


def ip_to_bytes(ip: str) -> bytes:
    return socket.inet_aton(ip)


def eth_header(src_mac: bytes, dst_mac: bytes, ethertype: int = 0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype)


def ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int, ident: int = 1) -> bytes:
    total_len = 20 + payload_len
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0x4000,
        64,
        proto,
        0,
        ip_to_bytes(src_ip),
        ip_to_bytes(dst_ip),
    )


def tcp_header(sport: int, dport: int, seq: int, ack: int, flags: int) -> bytes:
    return struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags,
        65535,
        0,
        0,
    )


def udp_header(sport: int, dport: int, payload_len: int) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + payload_len, 0)


def encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def dns_query_payload(tx_id: int, qname: str, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    q = encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    return hdr + q


def dns_response_payload(tx_id: int, qname: str, rcode: int = 0, a_ip: str = "93.184.216.34", ttl: int = 300) -> bytes:
    flags = 0x8180 | (rcode & 0x0F)
    ancount = 1 if rcode == 0 else 0
    hdr = struct.pack("!HHHHHH", tx_id & 0xFFFF, flags, 1, ancount, 0, 0)
    q = encode_dns_name(qname) + struct.pack("!HH", 1, 1)
    if rcode != 0:
        return hdr + q
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + ip_to_bytes(a_ip)
    return hdr + q + ans


class PcapBuilder:
    def __init__(self) -> None:
        self.records: List[Tuple[int, int, bytes]] = []
        self.ident = 1

    def add_tcp(self, ts_us: int, src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, payload: bytes = b"") -> None:
        pkt = (
            eth_header(b"\x00\x11\x22\x33\x44\x55", b"\xaa\xbb\xcc\xdd\xee\xff")
            + ipv4_header(src_ip, dst_ip, 6, 20 + len(payload), self.ident)
            + tcp_header(sport, dport, 1000, 0, flags)
            + payload
        )
        self.ident += 1
        self.records.append((ts_us // 1_000_000, ts_us % 1_000_000, pkt))

    def add_udp(self, ts_us: int, src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> None:
        pkt = (
            eth_header(b"\x00\x11\x22\x33\x44\x55", b"\xaa\xbb\xcc\xdd\xee\xff")
            + ipv4_header(src_ip, dst_ip, 17, 8 + len(payload), self.ident)
            + udp_header(sport, dport, len(payload))
            + payload
        )
        self.ident += 1
        self.records.append((ts_us // 1_000_000, ts_us % 1_000_000, pkt))

    def write(self, path: str) -> int:
        self.records.sort(key=lambda r: (r[0], r[1]))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for sec, usec, pkt in self.records:
                f.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)))
                f.write(pkt)
        return len(self.records)


def generate(seed: int, out_pcap: str, out_gt: str) -> None:
    rng = random.Random(seed)
    pb = PcapBuilder()
    t0 = BASE_TS_SEC * 1_000_000

    # Scenario A & I: Normal browsing-like TCP + background (spread over 0..100s)
    for i in range(25):
        ts = t0 + i * 2_000_000 + rng.randint(0, 500_000)
        pb.add_tcp(ts, "10.0.0.10", f"93.184.216.{10 + (i % 5)}", 40000 + i, 443, 0x02)
        pb.add_tcp(ts + 10_000, f"93.184.216.{10 + (i % 5)}", "10.0.0.10", 443, 40000 + i, 0x12)
        pb.add_tcp(ts + 20_000, "10.0.0.10", f"93.184.216.{10 + (i % 5)}", 40000 + i, 443, 0x10, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

    # Scenario B: Normal DNS
    for i in range(6):
        ts = t0 + 5_000_000 + i * 3_000_000
        tx = 0x1000 + i
        qname = f"www{i}.example.com"
        pb.add_udp(ts, "10.0.0.10", "8.8.8.8", 51000 + i, 53, dns_query_payload(tx, qname))
        pb.add_udp(ts + 15_000, "8.8.8.8", "10.0.0.10", 53, 51000 + i, dns_response_payload(tx, qname, rcode=0))

    # Scenario C: Controlled Port Scan (10.0.0.50 -> 10.0.0.200, 35 ports in 10s)
    for p in range(1000, 1035):
        ts = t0 + 120_000_000 + (p - 1000) * 100_000
        pb.add_tcp(ts, "10.0.0.50", "10.0.0.200", 55000 + (p - 1000), p, 0x02)

    # Scenario D: Beaconing-like (10.0.0.60 -> 198.51.100.42:8443 every 15s, 7 connections)
    for i in range(7):
        ts = t0 + 200_000_000 + i * 15_000_000
        pb.add_tcp(ts, "10.0.0.60", "198.51.100.42", 42000 + i, 8443, 0x02)

    # Scenario E: DNS Anomaly (10.0.0.70 high-entropy + NXDOMAIN)
    for i in range(12):
        ts = t0 + 320_000_000 + i * 500_000
        tx = 0x2000 + i
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(28))
        qname = f"{label}.bad.example"
        pb.add_udp(ts, "10.0.0.70", "8.8.8.8", 52000 + i, 53, dns_query_payload(tx, qname))
        pb.add_udp(ts + 10_000, "8.8.8.8", "10.0.0.70", 53, 52000 + i, dns_response_payload(tx, qname, rcode=3))

    # Scenario F: Benign connection burst (below threshold: 10 flows)
    for i in range(10):
        ts = t0 + 400_000_000 + i * 200_000
        pb.add_tcp(ts, "10.0.0.80", f"172.16.0.{10 + i}", 45000 + i, 443, 0x02)

    # Scenario G: Legitimate periodic NTP-like (10.0.0.90 -> 129.6.15.28:123 every 20s, 6 connections)
    for i in range(6):
        ts = t0 + 450_000_000 + i * 20_000_000
        pb.add_udp(ts, "10.0.0.90", "129.6.15.28", 53000 + i, 123, b"\x1b" + b"\x00" * 47)

    # Scenario H: Authorised scanner (10.0.0.250 -> 10.0.0.201, 32 ports)
    for p in range(2000, 2032):
        ts = t0 + 600_000_000 + (p - 2000) * 100_000
        pb.add_tcp(ts, "10.0.0.250", "10.0.0.201", 56000 + (p - 2000), p, 0x02)

    total_packets = pb.write(out_pcap)

    gt = {
        "dataset_version": DATASET_VERSION,
        "generator_version": GENERATOR_VERSION,
        "seed": seed,
        "total_packet_count": total_packets,
        "expected_detections": [
            {"scenario": "C", "type": "PORT_SCAN", "src_ip": "10.0.0.50", "allowlisted": False},
            {"scenario": "D", "type": "BEACONING", "src_ip": "10.0.0.60", "dst_ip": "198.51.100.42"},
            {"scenario": "E", "type": "DNS_ANOMALY", "src_ip": "10.0.0.70"},
        ],
        "benign_scenarios": [
            {"scenario": "A", "description": "Normal browsing-like TCP", "expected_outcome": "EXPECT_NO_ALERT"},
            {"scenario": "B", "description": "Normal DNS", "expected_outcome": "EXPECT_NO_ALERT"},
            {"scenario": "F", "description": "Benign small connection burst", "expected_outcome": "EXPECT_NO_ALERT"},
            {"scenario": "G", "description": "Legitimate periodic NTP-like", "expected_outcome": "KNOWN_LIMITATION"},
            {"scenario": "H", "description": "Authorised scanner (when allowlisted)", "expected_outcome": "EXPECT_ALERT_ANNOTATED"},
        ],
    }
    os.makedirs(os.path.dirname(out_gt), exist_ok=True)
    with open(out_gt, "w", encoding="utf-8") as f:
        json.dump(gt, f, indent=2)
    print(f"Generated {total_packets} packets -> {out_pcap}")
    print(f"Ground truth -> {out_gt}")


def main() -> None:
    parser = argparse.ArgumentParser(description="NetSentry synthetic PCAP generator")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out-pcap", default="tests/fixtures/generated/netsentry_synthetic.pcap")
    parser.add_argument("--out-gt", default="tests/fixtures/netsentry_ground_truth/netsentry_ground_truth.json")
    args = parser.parse_args()
    generate(args.seed, args.out_pcap, args.out_gt)


if __name__ == "__main__":
    main()
