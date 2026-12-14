#!/usr/bin/env python3
"""Unit and live Go-interop tests for the zero-dependency Python SYN5 client."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from tools.syn4ps3_client import (
    Syn4ps3Client,
    V2Frame,
    V2_FRAME_SIZE,
    V2_OP_POLICY_SET,
    generate_key128,
    parse_hex_key128,
    siphash24,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_udp_port(family: int = socket.AF_INET, host: str = "127.0.0.1") -> int:
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


class TestSyn4ps3PythonClient(unittest.TestCase):
    def test_siphash24_rfc_test_vector(self) -> None:
        # Official SipHash-2-4 reference vector (Aumasson & Bernstein) for 15-byte input 00..0e
        k0, k1 = parse_hex_key128("000102030405060708090a0b0c0d0e0f")
        tag = siphash24(k0, k1, bytes(range(15)))
        self.assertEqual(tag, 0xA129CA6149BE45E5)

    def test_frame_roundtrip_and_control_mac(self) -> None:
        key_hex, k0, k1 = generate_key128()
        self.assertEqual(len(key_hex), 32)
        f = V2Frame(opcode=V2_OP_POLICY_SET, seq=42, model_id=0)
        f.body[8:12] = (1).to_bytes(4, "big")
        f.sign_control(k0, k1)
        raw = f.marshal()
        self.assertEqual(len(raw), V2_FRAME_SIZE)

        dec = V2Frame.unmarshal(raw)
        self.assertTrue(dec.verify_control(k0, k1))
        dec.body[15] ^= 0x01
        self.assertFalse(dec.verify_control(k0, k1))

    def test_live_go_v2_serve_udp_ipv4_and_ipv6_interop(self) -> None:
        bin_path = REPO_ROOT / "bin" / "syn4ps3"
        model_path = REPO_ROOT / "testdata" / "v2_weights_0.json"
        if not bin_path.exists():
            self.skipTest(f"{bin_path} not built yet")

        key_hex, _, _ = generate_key128()
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "swarm.key"
            key_file.write_text(key_hex + "\n", encoding="utf-8")
            os.chmod(key_file, 0o600)

            port4 = _free_udp_port(socket.AF_INET, "127.0.0.1")
            proc = subprocess.Popen(
                [
                    str(bin_path),
                    "v2-serve-udp",
                    "--listen",
                    f"127.0.0.1:{port4}",
                    "--model0",
                    str(model_path),
                    "--auth-key-file",
                    str(key_file),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                time.sleep(0.35)
                with Syn4ps3Client("127.0.0.1", port4, auth_key_file=str(key_file), timeout=0.5) as cl:
                    pong = cl.ping()
                    self.assertEqual(pong.max_models, 8)
                    self.assertEqual(pong.active_slot, 0)

                    vec = [100 if i < 8 else -10 for i in range(64)]
                    r1 = cl.infer(vec)
                    self.assertEqual(len(r1.logits), 8)
                    self.assertGreater(r1.confidence, 0)

                    batch = cl.batch_infer([vec, [-10] * 64])
                    self.assertEqual(len(batch), 2)
                    self.assertEqual(batch[0].logits, r1.logits)

                    pol_rep = cl.set_policy(1, 0x04, inline_enforce=True, eval_stride=4, conf_threshold=90)
                    self.assertEqual(pol_rep.body[0], 1)
                    self.assertEqual(pol_rep.body[1], 4)
                    self.assertEqual(pol_rep.body[2], 90)

                    wd_rep = cl.weight_delta(2, 0, [1] * 16, db3=16)
                    self.assertEqual(wd_rep.body[0], 1)  # flipped active_slot 0 -> 1

                    fr_rep = cl.flow_reset(3, "10.0.0.1")
                    self.assertEqual(fr_rep.body[0], 1)

                    st = cl.stats()
                    self.assertGreaterEqual(st.rx_valid, 6)
                    self.assertEqual(st.weight_update, 1)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

            # Verify IPv6 loopback interop when host has ::1
            try:
                port6 = _free_udp_port(socket.AF_INET6, "::1")
            except OSError:
                return
            proc6 = subprocess.Popen(
                [
                    str(bin_path),
                    "v2-serve-udp",
                    "--listen",
                    f"[::1]:{port6}",
                    "--model0",
                    str(model_path),
                    "--auth-key-file",
                    str(key_file),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                time.sleep(0.35)
                with Syn4ps3Client("::1", port6, auth_key=key_hex, timeout=0.5) as cl6:
                    pong6 = cl6.ping()
                    self.assertEqual(pong6.max_models, 8)
                    r6 = cl6.infer([100 if i < 8 else -10 for i in range(64)])
                    self.assertEqual(len(r6.logits), 8)
            finally:
                proc6.terminate()
                proc6.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
