#!/usr/bin/env python3
"""Unit tests for tools/prepare_aof_dataset.py (no training runs executed)."""

from __future__ import annotations

import csv
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))
import prepare_aof_dataset as prep  # noqa: E402

SYN4PS3_BIN = os.path.join(REPO_ROOT, "bin", "syn4ps3")


def _ipv4_tcp_pkt(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, payload_len: int) -> bytes:
    import socket

    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    ip_tot = 20 + 20 + payload_len
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_tot,
        0,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 65535, 0, 0) + (b"\x00" * payload_len)
    return eth + ip + tcp


def _write_pcap(path: str, records: list[tuple[int, int, bytes]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, usec, pkt in records:
            fh.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)))
            fh.write(pkt)


class PrepareAOFDatasetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="syn4ps3-prep-aof-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_waterfill_and_early_preserving_sampling(self) -> None:
        self.assertEqual(prep.waterfill_quotas([500, 20, 500], 100), [40, 20, 40])
        self.assertEqual(prep.waterfill_quotas([10, 10], 100), [10, 10])
        rows = [[str(i)] * 65 for i in range(100)]
        kept = prep.sample_timeline_early_preserving(rows, 20)
        self.assertEqual(len(kept), 20)
        # First 25% (5 rows) preserved verbatim.
        self.assertEqual([r[0] for r in kept[:5]], ["0", "1", "2", "3", "4"])

    def test_end_to_end_ingress_only_extraction_and_manifest(self) -> None:
        if not os.path.isfile(SYN4PS3_BIN):
            self.skipTest("bin/syn4ps3 not built")

        aof_root = os.path.join(self.tmp, "samples")
        ben_dir = os.path.join(self.tmp, "benign")
        out_dir = os.path.join(self.tmp, "out")

        # Two AOF frameworks with bidirectional packets (target replies 10.99.42.20 -> 10.99.42.10 must be excluded!).
        for fw, ports in [("artex", [80, 443, 18002, 18003]), ("bugtraceai", [18002, 18004])]:
            recs = []
            for i in range(40):
                dp = ports[i % len(ports)]
                recs.append((1700000000, i * 400, _ipv4_tcp_pkt("10.99.42.10", "10.99.42.20", 40000 + i, dp, 0x02, 0)))
                recs.append((1700000000, i * 400 + 50, _ipv4_tcp_pkt("10.99.42.20", "10.99.42.10", dp, 40000 + i, 0x14, 0)))
            _write_pcap(os.path.join(aof_root, "sample-01", fw, "capture.pcap"), recs)

        # Benign captures across two profiles with different sizes to test --per-benign-profile-cap.
        ben_recs_a = [
            (1700000100, i * 15000, _ipv4_tcp_pkt("10.99.42.11", "10.99.42.20", 51000, 443, 0x18, 400))
            for i in range(32)
        ]
        ben_recs_b = [
            (1700000200, i * 5000, _ipv4_tcp_pkt("10.99.42.13", "10.99.42.20", 52000, 443, 0x18, 400))
            for i in range(80)
        ]
        _write_pcap(os.path.join(ben_dir, "browser_h2__session01.pcap"), ben_recs_a)
        _write_pcap(os.path.join(ben_dir, "nat_pool__session01.pcap"), ben_recs_b)

        subprocess.run(
            [
                sys.executable,
                os.path.join(REPO_ROOT, "tools", "prepare_aof_dataset.py"),
                "--syn4ps3-bin",
                SYN4PS3_BIN,
                "--aof-root",
                aof_root,
                "--benign-dir",
                ben_dir,
                "--stride",
                "4",
                "--min-packets",
                "4",
                "--per-framework-cap",
                "8",
                "--per-benign-profile-cap",
                "6",
                "--out-dir",
                out_dir,
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        with open(os.path.join(out_dir, "manifest.json"), "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["attack_groups"], ["artex", "bugtraceai"])
        self.assertEqual(manifest["benign_groups"], ["benign:browser_h2", "benign:nat_pool"])
        self.assertEqual(manifest["kept_by_group"]["artex"], 8)
        self.assertEqual(manifest["kept_by_group"]["bugtraceai"], 8)
        self.assertEqual(manifest["kept_by_group"]["benign:browser_h2"], 6)
        self.assertEqual(manifest["kept_by_group"]["benign:nat_pool"], 6)
        for cap in manifest["captures"]:
            # Each AOF capture had 40 ingress + 40 egress packets; only 40 ingress must be counted!
            if cap["label"] == 1:
                self.assertEqual(cap["ipv4_packets"], 40)
                self.assertEqual(cap["flows_tracked"], 1)

        with open(os.path.join(out_dir, "dataset_grouped.csv"), "r", encoding="utf-8") as fh:
            rows = list(csv.reader(fh))
        self.assertEqual(len(rows[0]), 67)
        self.assertEqual(len(rows) - 1, 28)


if __name__ == "__main__":
    unittest.main()
