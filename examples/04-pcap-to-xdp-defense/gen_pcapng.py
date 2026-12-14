#!/usr/bin/env python3
"""Generate a realistic multi-flow PCAPNG (.pcapng) capture containing benign_web (0),
burst_ddos (1), and port_scan (2) flows across 24 source IPs, writing an --ip-labels
string file for `syn4ps3 v2-extract-pcap`. Uses Python 3 stdlib only.
"""

from __future__ import annotations

import argparse
import os
import random
import socket
import struct
from typing import List, Tuple


def _block(btype: int, body: bytes) -> bytes:
    pad = (-len(body)) & 3
    total = 12 + len(body) + pad
    return struct.pack("<II", btype, total) + body + (b"\x00" * pad) + struct.pack("<I", total)


def _eth_ipv4(src_ip: str, dst_ip: str, proto: int, l4: bytes) -> bytes:
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    tot = 20 + len(l4)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        tot,
        0,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + l4


def _udp_pkt(src_ip: str, dst_ip: str, dport: int, payload_len: int) -> bytes:
    l4 = struct.pack("!HHHH", 42000, dport, 8 + payload_len, 0) + (b"\xaa" * payload_len)
    return _eth_ipv4(src_ip, dst_ip, 17, l4)


def _icmp_pkt(src_ip: str, dst_ip: str, payload_len: int) -> bytes:
    l4 = b"\x08\x00\x00\x00\x00\x01\x00\x01" + (b"\x00" * payload_len)
    return _eth_ipv4(src_ip, dst_ip, 1, l4)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic multi-class PCAPNG capture for syn4ps3.")
    parser.add_argument("--out", required=True, help="output .pcapng path")
    parser.add_argument("--labels-out", required=True, help="output path for comma-separated --ip-labels string")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    dst_ip = "10.50.0.1"
    records: List[Tuple[int, bytes]] = []  # (ts_us, frame)
    ip_labels: List[str] = []

    base_us = 1_700_000_000 * 1_000_000
    flows_per_class = 8

    # Class 0: benign_web (steady ICMP/small packets, ~25-45 ms apart, no port churn)
    for k in range(flows_per_class):
        ip = f"10.50.1.{10 + k}"
        ip_labels.append(f"{ip}=benign_web")
        ts = base_us + k * 5_000_000
        for _ in range(16):
            records.append((ts, _icmp_pkt(ip, dst_ip, rng.randint(48, 84))))
            ts += rng.randint(20_000, 45_000)

    # Class 1: burst_ddos (rapid large UDP floods on fixed port 53, ~60-200 us apart)
    for k in range(flows_per_class):
        ip = f"10.50.2.{10 + k}"
        ip_labels.append(f"{ip}=burst_ddos")
        ts = base_us + 50_000_000 + k * 5_000_000
        for _ in range(16):
            records.append((ts, _udp_pkt(ip, dst_ip, 53, rng.randint(600, 1100))))
            ts += rng.randint(60, 220)

    # Class 2: port_scan (rapid small UDP probes sweeping distinct destination ports)
    for k in range(flows_per_class):
        ip = f"10.50.3.{10 + k}"
        ip_labels.append(f"{ip}=port_scan")
        ts = base_us + 100_000_000 + k * 5_000_000
        base_port = 1000 + k * 100
        for p in range(16):
            records.append((ts, _udp_pkt(ip, dst_ip, base_port + p, rng.randint(12, 36))))
            ts += rng.randint(120, 450)

    records.sort(key=lambda r: r[0])

    # Assemble PCAPNG: SHB + IDB (Ethernet, default 10^-6 s) + EPBs
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb_body = struct.pack("<HHI", 1, 0, 65535)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "wb") as fh:
        fh.write(_block(0x0A0D0D0A, shb_body))
        fh.write(_block(0x00000001, idb_body))
        for ts_us, frame in records:
            epb = struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF, len(frame), len(frame)) + frame
            fh.write(_block(0x00000006, epb))

    with open(args.labels_out, "w", encoding="utf-8") as fh:
        fh.write(",".join(ip_labels) + "\n")

    print(f"generated {args.out}: {len(records)} packets across {len(ip_labels)} flows (3 classes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
