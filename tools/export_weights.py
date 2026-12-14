#!/usr/bin/env python3
"""Export externally trained float weights (PyTorch, NumPy .npz, or JSON) to
syn4ps3 FloatV1Weights (16->8->4) or FloatV2Weights (64->32->16->8) JSON.

Requires only the Python 3 standard library for JSON and --demo workflows.
Optional PyTorch (.pt/.pth) or NumPy (.npz) inputs import torch/numpy on demand.

Examples:
  # Self-contained demo (zero third-party dependencies):
  python3 tools/export_weights.py --demo --arch v2 --out /tmp/v2_float.json --demo-calib /tmp/v2_calib.csv
  syn4ps3 v2-quantize --in /tmp/v2_float.json --calib /tmp/v2_calib.csv --out-weights /tmp/v2_xdp.json

  # Export a PyTorch state_dict (auto-detects w1/fc1.weight/net.0.weight/...):
  python3 tools/export_weights.py --arch v2 --in model.pt --out v2_float.json --input-scale 127.0

  # Export with explicit layer key mapping and ReLU-only (no GELU/residual):
  python3 tools/export_weights.py --arch v2 --in model.npz --out v2_float.json \
      --keys w1=layer1.W,b1=layer1.b,w2=layer2.W,b2=layer2.b,w3=layer3.W,b3=layer3.b \
      --no-gelu --no-residual
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
from typing import Any, Dict, List, Sequence, Tuple

ARCH_SHAPES: Dict[str, Dict[str, Tuple[int, ...]]] = {
    "v1": {
        "w1": (8, 16),
        "b1": (8,),
        "w2": (4, 8),
        "b2": (4,),
    },
    "v2": {
        "w1": (32, 64),
        "b1": (32,),
        "w2": (16, 32),
        "b2": (16,),
        "w3": (8, 16),
        "b3": (8,),
    },
}

DEFAULT_CANDIDATES: Dict[str, Tuple[str, ...]] = {
    "w1": ("w1", "W1", "fc1.weight", "l1.weight", "layer1.weight", "linear1.weight", "0.weight", "net.0.weight", "model.0.weight"),
    "b1": ("b1", "B1", "fc1.bias", "l1.bias", "layer1.bias", "linear1.bias", "0.bias", "net.0.bias", "model.0.bias"),
    "w2": ("w2", "W2", "fc2.weight", "l2.weight", "layer2.weight", "linear2.weight", "2.weight", "net.2.weight", "model.2.weight"),
    "b2": ("b2", "B2", "fc2.bias", "l2.bias", "layer2.bias", "linear2.bias", "2.bias", "net.2.bias", "model.2.bias"),
    "w3": ("w3", "W3", "fc3.weight", "l3.weight", "layer3.weight", "linear3.weight", "4.weight", "net.4.weight", "model.4.weight"),
    "b3": ("b3", "B3", "fc3.bias", "l3.bias", "layer3.bias", "linear3.bias", "4.bias", "net.4.bias", "model.4.bias"),
}


def _to_python(val: Any) -> Any:
    if hasattr(val, "detach") and hasattr(val, "cpu") and hasattr(val, "tolist"):
        return val.detach().cpu().tolist()
    if hasattr(val, "tolist"):
        return val.tolist()
    return val


def _validate_1d(name: str, data: Any, dim: int) -> List[float]:
    arr = _to_python(data)
    if not isinstance(arr, list) or len(arr) != dim:
        got = len(arr) if isinstance(arr, list) else type(arr).__name__
        raise ValueError(f"{name}: expected shape ({dim},), got {got}")
    out: List[float] = []
    for i, v in enumerate(arr):
        f = float(v)
        if not math.isfinite(f):
            raise ValueError(f"{name}[{i}]: non-finite value {v!r}")
        out.append(f)
    return out


def _validate_2d(name: str, data: Any, rows: int, cols: int, transpose: bool = False) -> List[List[float]]:
    arr = _to_python(data)
    if not isinstance(arr, list) or len(arr) == 0 or not isinstance(arr[0], list):
        raise ValueError(f"{name}: expected 2D array of shape ({rows}, {cols})")
    r, c = len(arr), len(arr[0])
    if any(not isinstance(row, list) or len(row) != c for row in arr):
        raise ValueError(f"{name}: ragged 2D array")
    if transpose:
        arr = [[arr[i][j] for i in range(r)] for j in range(c)]
        r, c = c, r
    if (r, c) != (rows, cols):
        hint = " (pass --transpose if stored as [in, out])" if (c, r) == (rows, cols) else ""
        raise ValueError(f"{name}: expected shape ({rows}, {cols}), got ({r}, {c}){hint}")
    out: List[List[float]] = []
    for i, row in enumerate(arr):
        prow: List[float] = []
        for j, v in enumerate(row):
            f = float(v)
            if not math.isfinite(f):
                raise ValueError(f"{name}[{i}][{j}]: non-finite value {v!r}")
            prow.append(f)
        out.append(prow)
    return out


def _load_source_dict(path: str) -> Dict[str, Any]:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict):
            raise ValueError(f"{path}: JSON root must be an object")
        return obj
    if ext == ".npz":
        try:
            import numpy as np  # type: ignore
        except ImportError as exc:
            raise RuntimeError("reading .npz requires numpy (pip install numpy)") from exc
        with np.load(path, allow_pickle=False) as zf:
            return {k: zf[k] for k in zf.files}
    if ext in (".pt", ".pth", ".bin"):
        try:
            import torch  # type: ignore
        except ImportError as exc:
            raise RuntimeError("reading .pt/.pth requires torch (pip install torch)") from exc
        try:
            obj = torch.load(path, map_location="cpu", weights_only=True)
        except TypeError:
            obj = torch.load(path, map_location="cpu")
        if isinstance(obj, dict) and "state_dict" in obj and isinstance(obj["state_dict"], dict):
            obj = obj["state_dict"]
        if not isinstance(obj, dict):
            raise ValueError(f"{path}: expected a state_dict mapping, got {type(obj).__name__}")
        return obj
    raise ValueError(f"unsupported input extension {ext!r} (expected .json, .npz, .pt, or .pth)")


def _parse_key_map(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not raw.strip():
        return out
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid --keys entry {item!r} (expected target=source)")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _resolve_tensor(src: Dict[str, Any], target: str, explicit: Dict[str, str]) -> Any:
    if target in explicit:
        key = explicit[target]
        if key not in src:
            raise KeyError(f"mapped key {key!r} for {target} not found; available keys: {sorted(src.keys())}")
        return src[key]
    for cand in DEFAULT_CANDIDATES[target]:
        if cand in src:
            return src[cand]
    raise KeyError(f"could not locate {target} in input (available keys: {sorted(src.keys())}; use --keys)")


def _build_demo(arch: str, seed: int) -> Tuple[Dict[str, Any], List[Tuple[List[float], int]]]:
    rng = random.Random(seed)
    if arch == "v1":
        in_dim, h1_dim, out_dim = 16, 8, 4
        w1 = [[0.0] * in_dim for _ in range(h1_dim)]
        b1 = [0.0] * h1_dim
        w2 = [[0.0] * h1_dim for _ in range(out_dim)]
        b2 = [0.0] * out_dim
        for c in range(out_dim):
            for k in range(in_dim // out_dim):
                w1[c * 2][c * (in_dim // out_dim) + k] = 0.85
            w2[c][c * 2] = 1.5
        payload: Dict[str, Any] = {"w1": w1, "b1": b1, "w2": w2, "b2": b2}
    else:
        in_dim, h1_dim, h2_dim, out_dim = 64, 32, 16, 8
        w1 = [[0.0] * in_dim for _ in range(h1_dim)]
        b1 = [0.0] * h1_dim
        w2 = [[0.0] * h1_dim for _ in range(h2_dim)]
        b2 = [0.0] * h2_dim
        w3 = [[0.0] * h2_dim for _ in range(out_dim)]
        b3 = [0.0] * out_dim
        for c in range(out_dim):
            for k in range(in_dim // out_dim):
                w1[c * 4][c * (in_dim // out_dim) + k] = 0.8
            w2[c * 2][c * 4] = 0.9
            w3[c][c * 2] = 1.6
        payload = {"w1": w1, "b1": b1, "w2": w2, "b2": b2, "w3": w3, "b3": b3}

    block = in_dim // out_dim
    calib: List[Tuple[List[float], int]] = []
    for c in range(out_dim):
        for _ in range(8):
            row = [
                (0.9 + rng.gauss(0.0, 0.05)) if (c * block <= i < (c + 1) * block) else (-0.2 + rng.gauss(0.0, 0.05))
                for i in range(in_dim)
            ]
            calib.append((row, c))
    return payload, calib


def _write_calib_csv(path: str, rows: Sequence[Tuple[List[float], int]]) -> None:
    if not rows:
        return
    dim = len(rows[0][0])
    with open(path, "w", encoding="utf-8") as fh:
        header = ",".join(f"f{i}" for i in range(dim)) + ",label\n"
        fh.write(header)
        for feats, label in rows:
            vals = ",".join(f"{v:.5f}" for v in feats)
            fh.write(f"{vals},{label}\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export PyTorch/NumPy/JSON float MLP weights to syn4ps3 FloatV1Weights / FloatV2Weights JSON."
    )
    parser.add_argument("--arch", choices=("v1", "v2"), default="v2", help="target architecture (v1: 16->8->4, v2: 64->32->16->8)")
    parser.add_argument("--in", dest="in_path", default="", help="input weights file (.pt, .pth, .npz, or .json)")
    parser.add_argument("--out", dest="out_path", required=True, help="output float weights JSON path (or '-' for stdout)")
    parser.add_argument("--keys", default="", help="explicit comma-separated mapping target=source (e.g. w1=fc1.weight,b1=fc1.bias,...)")
    parser.add_argument("--transpose", action="store_true", help="transpose 2D weight matrices from [in, out] to [out, in]")
    parser.add_argument("--input-scale", type=float, default=127.0, help="input divisor (x_int8 / input_scale; default 127.0)")
    parser.add_argument("--no-gelu", action="store_true", help="v2 only: disable GELU LUT (use ReLU)")
    parser.add_argument("--no-residual", action="store_true", help="v2 only: disable pooled residual skip connection")
    parser.add_argument("--demo", action="store_true", help="generate a self-contained separable demo weight set (no PyTorch/NumPy needed)")
    parser.add_argument("--demo-calib", default="", help="optional CSV path to write matching demo calibration samples")
    parser.add_argument("--seed", type=int, default=2026, help="PRNG seed for --demo calibration samples")
    args = parser.parse_args(argv)

    if args.input_scale <= 0 or not math.isfinite(args.input_scale):
        print(f"error: --input-scale must be finite and > 0 (got {args.input_scale})", file=sys.stderr)
        return 2
    if not args.demo and not args.in_path:
        print("error: specify --in <path> or --demo", file=sys.stderr)
        return 2
    if args.demo and args.in_path:
        print("error: --demo and --in are mutually exclusive", file=sys.stderr)
        return 2

    shapes = ARCH_SHAPES[args.arch]
    if args.demo:
        src, calib_rows = _build_demo(args.arch, args.seed)
        if args.demo_calib:
            _write_calib_csv(args.demo_calib, calib_rows)
    else:
        src = _load_source_dict(args.in_path)

    explicit = _parse_key_map(args.keys)
    out: Dict[str, Any] = {}
    for name, shape in shapes.items():
        tensor = _resolve_tensor(src, name, explicit)
        if len(shape) == 1:
            out[name] = _validate_1d(name, tensor, shape[0])
        else:
            out[name] = _validate_2d(name, tensor, shape[0], shape[1], transpose=args.transpose)

    out["input_scale"] = args.input_scale
    if args.arch == "v2":
        out["use_gelu"] = not args.no_gelu
        out["use_residual"] = not args.no_residual

    encoded = json.dumps(out, indent=2) + "\n"
    if args.out_path == "-":
        sys.stdout.write(encoded)
    else:
        parent = os.path.dirname(os.path.abspath(args.out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_path, "w", encoding="utf-8") as fh:
            fh.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
