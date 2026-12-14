#!/usr/bin/env python3
"""End-to-end verification tests for tools/export_weights.py.

Runs with stdlib unittest for JSON/--demo paths, and exercises real PyTorch
(.pt/.pth) and NumPy (.npz) exports + syn4ps3 quantize/v2-quantize parity when
torch and numpy are installed (e.g. inside .venv created by `make python-env`).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPORT_SCRIPT = os.path.join(REPO_ROOT, "tools", "export_weights.py")
SYN4PS3_BIN = os.path.join(REPO_ROOT, "bin", "syn4ps3")


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, text=True, capture_output=True)


class ExportWeightsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="syn4ps3-export-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_demo_and_json_v1_v2(self) -> None:
        for arch in ("v1", "v2"):
            out_json = os.path.join(self.tmp, f"{arch}_demo.json")
            calib_csv = os.path.join(self.tmp, f"{arch}_calib.csv")
            _run([
                sys.executable,
                EXPORT_SCRIPT,
                "--demo",
                "--arch",
                arch,
                "--out",
                out_json,
                "--demo-calib",
                calib_csv,
            ])
            with open(out_json, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["input_scale"], 127.0)
            if os.path.isfile(SYN4PS3_BIN):
                subcmd = "quantize" if arch == "v1" else "v2-quantize"
                out_xdp = os.path.join(self.tmp, f"{arch}_xdp.json")
                res = _run([
                    SYN4PS3_BIN,
                    subcmd,
                    "--in",
                    out_json,
                    "--calib",
                    calib_csv,
                    "--out-weights",
                    out_xdp,
                    "--json",
                ])
                report = json.loads(res.stdout)
                self.assertGreaterEqual(report["top1_agreement"], 0.99)
                self.assertGreaterEqual(report["quant_accuracy"], 0.99)

    def test_numpy_npz_export_and_transpose(self) -> None:
        try:
            import numpy as np  # type: ignore
        except ImportError:
            self.skipTest("numpy not installed")

        # Build separable v2 (64->32->16->8) weights stored transposed as [in, out].
        w1 = np.zeros((64, 32), dtype=np.float32)
        b1 = np.zeros((32,), dtype=np.float32)
        w2 = np.zeros((32, 16), dtype=np.float32)
        b2 = np.zeros((16,), dtype=np.float32)
        w3 = np.zeros((16, 8), dtype=np.float32)
        b3 = np.zeros((8,), dtype=np.float32)
        for c in range(8):
            w1[c * 8 : (c + 1) * 8, c * 4] = 0.8
            w2[c * 4, c * 2] = 0.9
            w3[c * 2, c] = 1.6

        npz_path = os.path.join(self.tmp, "model_v2.npz")
        np.savez(
            npz_path,
            L1_W=w1,
            L1_b=b1,
            L2_W=w2,
            L2_b=b2,
            L3_W=w3,
            L3_b=b3,
        )

        out_json = os.path.join(self.tmp, "npz_v2.json")
        _run([
            sys.executable,
            EXPORT_SCRIPT,
            "--arch",
            "v2",
            "--in",
            npz_path,
            "--out",
            out_json,
            "--keys",
            "w1=L1_W,b1=L1_b,w2=L2_W,b2=L2_b,w3=L3_W,b3=L3_b",
            "--transpose",
            "--no-gelu",
            "--no-residual",
        ])

        with open(out_json, "r", encoding="utf-8") as fh:
            exported = json.load(fh)
        self.assertEqual(exported["use_gelu"], False)
        self.assertEqual(exported["use_residual"], False)
        self.assertEqual(len(exported["w1"]), 32)
        self.assertEqual(len(exported["w1"][0]), 64)

        if os.path.isfile(SYN4PS3_BIN):
            calib_csv = os.path.join(self.tmp, "npz_calib.csv")
            _run([
                sys.executable,
                EXPORT_SCRIPT,
                "--demo",
                "--arch",
                "v2",
                "--out",
                os.path.join(self.tmp, "unused.json"),
                "--demo-calib",
                calib_csv,
            ])
            out_xdp = os.path.join(self.tmp, "npz_xdp.json")
            res = _run([
                SYN4PS3_BIN,
                "v2-quantize",
                "--in",
                out_json,
                "--calib",
                calib_csv,
                "--out-weights",
                out_xdp,
                "--json",
            ])
            report = json.loads(res.stdout)
            self.assertEqual(report["model"]["flags"], 0)
            self.assertEqual(report["top1_agreement"], 1.0)
            self.assertEqual(report["quant_accuracy"], 1.0)

    def test_pytorch_state_dict_and_checkpoint_export(self) -> None:
        try:
            import torch  # type: ignore
            import torch.nn as nn  # type: ignore
        except ImportError:
            self.skipTest("torch not installed")

        torch.manual_seed(2026)

        # 1. Plain nn.Sequential (auto-detects 0.weight, 2.weight, 4.weight) for v2.
        seq_v2 = nn.Sequential(
            nn.Linear(64, 32),
            nn.GELU(),
            nn.Linear(32, 16),
            nn.GELU(),
            nn.Linear(16, 8),
        )
        with torch.no_grad():
            for p in seq_v2.parameters():
                p.zero_()
            for c in range(8):
                seq_v2[0].weight[c * 4, c * 8 : (c + 1) * 8] = 0.8
                seq_v2[2].weight[c * 2, c * 4] = 0.9
                seq_v2[4].weight[c, c * 2] = 1.6

        pt_path = os.path.join(self.tmp, "seq_v2.pt")
        torch.save(seq_v2.state_dict(), pt_path)

        out_v2 = os.path.join(self.tmp, "torch_v2.json")
        _run([
            sys.executable,
            EXPORT_SCRIPT,
            "--arch",
            "v2",
            "--in",
            pt_path,
            "--out",
            out_v2,
        ])

        # 2. Wrapped checkpoint {"state_dict": ...} with named fc1/fc2 modules for v1.
        class V1Net(nn.Module):
            def __init__(self) -> None:
                super().__init__()
                self.fc1 = nn.Linear(16, 8)
                self.fc2 = nn.Linear(8, 4)

        v1_net = V1Net()
        with torch.no_grad():
            for p in v1_net.parameters():
                p.zero_()
            for c in range(4):
                v1_net.fc1.weight[c * 2, c * 4 : (c + 1) * 4] = 0.85
                v1_net.fc2.weight[c, c * 2] = 1.5

        pth_path = os.path.join(self.tmp, "v1_ckpt.pth")
        torch.save({"epoch": 10, "state_dict": v1_net.state_dict()}, pth_path)

        out_v1 = os.path.join(self.tmp, "torch_v1.json")
        _run([
            sys.executable,
            EXPORT_SCRIPT,
            "--arch",
            "v1",
            "--in",
            pth_path,
            "--out",
            out_v1,
        ])

        if os.path.isfile(SYN4PS3_BIN):
            # Quantize both PyTorch-exported models and verify 100% parity.
            for arch, weight_json, subcmd in (
                ("v1", out_v1, "quantize"),
                ("v2", out_v2, "v2-quantize"),
            ):
                calib_csv = os.path.join(self.tmp, f"torch_{arch}_calib.csv")
                _run([
                    sys.executable,
                    EXPORT_SCRIPT,
                    "--demo",
                    "--arch",
                    arch,
                    "--out",
                    os.path.join(self.tmp, f"torch_{arch}_unused.json"),
                    "--demo-calib",
                    calib_csv,
                ])
                out_xdp = os.path.join(self.tmp, f"torch_{arch}_xdp.json")
                res = _run([
                    SYN4PS3_BIN,
                    subcmd,
                    "--in",
                    weight_json,
                    "--calib",
                    calib_csv,
                    "--out-weights",
                    out_xdp,
                    "--json",
                ])
                report = json.loads(res.stdout)
                self.assertEqual(report["top1_agreement"], 1.0)
                self.assertEqual(report["quant_accuracy"], 1.0)

    def test_pytorch_qat_train_export_and_quantize(self) -> None:
        try:
            import torch  # noqa: F401
            import numpy  # noqa: F401
        except ImportError:
            self.skipTest("torch/numpy not installed")

        qat_script = os.path.join(REPO_ROOT, "tools", "qat_v2.py")
        calib_csv = os.path.join(self.tmp, "qat_data.csv")
        _run([
            sys.executable,
            EXPORT_SCRIPT,
            "--demo",
            "--arch",
            "v2",
            "--out",
            os.path.join(self.tmp, "unused.json"),
            "--demo-calib",
            calib_csv,
        ])

        qat_pt = os.path.join(self.tmp, "qat_v2.pt")
        qat_scaler = os.path.join(self.tmp, "qat_scaler.json")
        _run([
            sys.executable,
            qat_script,
            "--dataset",
            calib_csv,
            "--epochs",
            "60",
            "--out",
            qat_pt,
            "--out-scaler",
            qat_scaler,
        ])

        qat_float = os.path.join(self.tmp, "qat_float.json")
        _run([
            sys.executable,
            EXPORT_SCRIPT,
            "--arch",
            "v2",
            "--in",
            qat_pt,
            "--out",
            qat_float,
        ])

        if os.path.isfile(SYN4PS3_BIN):
            qat_xdp = os.path.join(self.tmp, "qat_xdp.json")
            res = _run([
                SYN4PS3_BIN,
                "v2-quantize",
                "--in",
                qat_float,
                "--calib",
                calib_csv,
                "--scaler",
                qat_scaler,
                "--out-weights",
                qat_xdp,
                "--json",
            ])
            report = json.loads(res.stdout)
            self.assertGreaterEqual(report["top1_agreement"], 0.95)
            self.assertGreaterEqual(report["quant_accuracy"], 0.95)


if __name__ == "__main__":
    unittest.main()
