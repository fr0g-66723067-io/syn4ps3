#!/usr/bin/env python3
"""PyTorch Quantization-Aware Training (QAT) module matching syn4ps3 bpf/v2_core.h.

Uses Straight-Through Estimator (STE) symmetric int8 fake-quantization on weights
and intermediate activations so models trained on noisy real-world datasets retain
high accuracy after fixed-point conversion via tools/export_weights.py and
`syn4ps3 v2-quantize`.

Layer parameter names (`fc1.weight`, `fc1.bias`, `fc2.*`, `fc3.*`) are directly
auto-detected by tools/export_weights.py with zero key remapping.

CLI usage (inside .venv created by `make python-env`):
  .venv/bin/python tools/qat_v2.py \
      --dataset ./my_flows.csv --out ./qat_v2.pt --out-scaler ./qat_scaler.json
  .venv/bin/python tools/export_weights.py --arch v2 --in ./qat_v2.pt --out ./qat_float.json
  ./bin/syn4ps3 v2-quantize --in ./qat_float.json --calib ./my_flows.csv \
      --scaler ./qat_scaler.json --out-weights ./qat_xdp.json
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from typing import List, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F


class _SymInt8STE(torch.autograd.Function):
    """Symmetric per-tensor int8 [-127, 127] fake-quantization with Straight-Through Estimator."""

    @staticmethod
    def forward(ctx, x: torch.Tensor, scale: torch.Tensor) -> torch.Tensor:
        s = torch.clamp(scale, min=1e-8)
        q = torch.clamp(torch.round(x / s), -127.0, 127.0)
        return q * s

    @staticmethod
    def backward(ctx, grad_output: torch.Tensor):
        return grad_output, None


def fake_quant_sym_int8(x: torch.Tensor) -> torch.Tensor:
    max_abs = x.detach().abs().max()
    if max_abs.item() < 1e-8:
        return x
    return _SymInt8STE.apply(x, max_abs / 127.0)


class QATLinear(nn.Linear):
    """nn.Linear with symmetric int8 STE weight fake-quantization during forward()."""

    def __init__(self, in_features: int, out_features: int, qat: bool = True) -> None:
        super().__init__(in_features, out_features, bias=True)
        self.qat = qat

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        w = fake_quant_sym_int8(self.weight) if self.qat else self.weight
        return F.linear(x, w, self.bias)


class Syn4ps3V2QATMLP(nn.Module):
    """Quantization-Aware 64->32->16->8 MLP matching bpf/v2_core.h semantics."""

    def __init__(self, use_gelu: bool = True, use_residual: bool = True, qat: bool = True) -> None:
        super().__init__()
        self.use_gelu = use_gelu
        self.use_residual = use_residual
        self.qat = qat
        self.fc1 = QATLinear(64, 32, qat=qat)
        self.fc2 = QATLinear(32, 16, qat=qat)
        self.fc3 = QATLinear(16, 8, qat=qat)

    def _act(self, x: torch.Tensor) -> torch.Tensor:
        return F.gelu(x) if self.use_gelu else F.relu(x)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if self.qat:
            # Inputs arrive in XDP as int8 / 127.0
            x = torch.clamp(torch.round(x * 127.0), -128.0, 127.0) / 127.0
        h1 = self._act(self.fc1(x))
        if self.qat:
            h1 = fake_quant_sym_int8(h1)
        h2_pre = self.fc2(h1)
        if self.use_residual:
            res = 0.5 * (h1[:, 0::2] + h1[:, 1::2])
            h2_pre = h2_pre + res
        h2 = self._act(h2_pre)
        if self.qat:
            h2 = fake_quant_sym_int8(h2)
        return self.fc3(h2)


def load_csv_dataset(path: str) -> Tuple[np.ndarray, np.ndarray, List[str]]:
    rows_x: List[List[float]] = []
    raw_labels: List[str] = []
    with open(path, "r", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        for row_idx, row in enumerate(reader):
            if not row or row[0].strip().startswith("#"):
                continue
            if len(row) != 65:
                continue
            if row_idx == 0:
                try:
                    float(row[0])
                except ValueError:
                    continue
            rows_x.append([float(v) for v in row[:64]])
            raw_labels.append(row[64].strip())
    if not rows_x:
        raise ValueError(f"{path}: no 64-feature labeled rows found")

    # Resolve integer labels or canonical/ordered string labels.
    label_names: List[str] = []
    ys: List[int] = []
    if all(lbl.isdigit() for lbl in raw_labels):
        ys = [int(lbl) for lbl in raw_labels]
    else:
        canonical_tables = [
            ["benign_web", "burst_ddos", "port_scan", "exfil_tunnel", "dns_amp", "c2_beacon", "lateral_smb", "crypto_miner"],
            ["benign_web", "ai_attacker", "port_scan", "exfil_tunnel", "dns_amp", "c2_beacon", "lateral_smb", "burst_ddos"],
            ["benign_sys", "priv_escalation", "mem_corruption", "code_injection", "fileless_exec", "container_escape", "kernel_tamper", "cred_exfil_shell"],
        ]
        unique_set = set(raw_labels)
        matched_table = next((tbl for tbl in canonical_tables if unique_set.issubset(tbl)), None)
        if matched_table is not None:
            label_names = list(matched_table)
            idx_map = {name: i for i, name in enumerate(matched_table)}
            ys = [idx_map[lbl] for lbl in raw_labels]
        else:
            seen: dict[str, int] = {}
            for lbl in raw_labels:
                if lbl not in seen:
                    seen[lbl] = len(label_names)
                    label_names.append(lbl)
                ys.append(seen[lbl])
    if any(y < 0 or y >= 8 for y in ys):
        raise ValueError(f"{path}: class labels must be in [0..7]")
    return np.asarray(rows_x, dtype=np.float64), np.asarray(ys, dtype=np.int64), label_names


def fit_scaler(X: np.ndarray, labels: List[str]) -> dict:
    # Preserve identity scaling if features are already int8 integers in [-128, 127].
    if np.all(np.isfinite(X)) and np.all(X >= -128.0) and np.all(X <= 127.0) and np.all(X == np.rint(X)):
        return {
            "mode": "none",
            "dim": 64,
            "center": [0.0] * 64,
            "scale": [1.0] * 64,
            **({"labels": labels} if labels else {}),
        }
    mean = X.mean(axis=0)
    std = X.std(axis=0)
    scale = np.where(std > 1e-6, 3.0 * std, 1.0)
    return {
        "mode": "zscore",
        "dim": 64,
        "center": [float(v) for v in mean],
        "scale": [float(v) for v in scale],
        **({"labels": labels} if labels else {}),
    }


def apply_scaler(X: np.ndarray, sc: dict) -> np.ndarray:
    if sc["mode"] == "none":
        q = np.clip(np.rint(X), -128.0, 127.0)
    else:
        center = np.asarray(sc["center"], dtype=np.float64)
        scale = np.asarray(sc["scale"], dtype=np.float64)
        q = np.clip(np.rint(((X - center) / scale) * 127.0), -128.0, 127.0)
    return (q / 127.0).astype(np.float32)


def main() -> int:
    parser = argparse.ArgumentParser(description="Quantization-Aware Training (QAT) for syn4ps3 v2 64->32->16->8 MLP.")
    parser.add_argument("--dataset", required=True, help="labeled 64-feature CSV dataset path")
    parser.add_argument("--out", required=True, help="output PyTorch state_dict .pt path")
    parser.add_argument("--out-scaler", default="", help="optional output syn4ps3 Scaler JSON path")
    parser.add_argument("--epochs", type=int, default=120, help="training epochs (default 120)")
    parser.add_argument("--lr", type=float, default=1.5e-2, help="AdamW learning rate (default 0.015)")
    parser.add_argument("--seed", type=int, default=2026, help="PRNG seed")
    parser.add_argument("--no-gelu", action="store_true", help="train ReLU-only model (pair with export_weights.py --no-gelu)")
    parser.add_argument("--no-residual", action="store_true", help="disable pooled residual skip")
    args = parser.parse_args()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    X_raw, y_all, labels = load_csv_dataset(args.dataset)
    rng = np.random.default_rng(args.seed)
    perm = rng.permutation(len(y_all))
    X_raw, y_all = X_raw[perm], y_all[perm]

    split = max(1, int(0.8 * len(y_all)))
    if split == len(y_all):
        X_tr_raw, y_tr, X_ev_raw, y_ev = X_raw, y_all, X_raw, y_all
    else:
        X_tr_raw, y_tr = X_raw[:split], y_all[:split]
        X_ev_raw, y_ev = X_raw[split:], y_all[split:]

    sc = fit_scaler(X_tr_raw, labels)
    X_tr = torch.from_numpy(apply_scaler(X_tr_raw, sc))
    y_tr_t = torch.from_numpy(y_tr)
    X_ev = torch.from_numpy(apply_scaler(X_ev_raw, sc))
    y_ev_t = torch.from_numpy(y_ev)

    model = Syn4ps3V2QATMLP(use_gelu=not args.no_gelu, use_residual=not args.no_residual, qat=True)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-3)
    loss_fn = nn.CrossEntropyLoss()

    model.train()
    for _ in range(args.epochs):
        opt.zero_grad()
        loss = loss_fn(model(X_tr), y_tr_t)
        loss.backward()
        opt.step()

    model.eval()
    with torch.no_grad():
        preds = model(X_ev).argmax(dim=1)
        acc = (preds == y_ev_t).float().mean().item()

    parent = os.path.dirname(os.path.abspath(args.out))
    if parent:
        os.makedirs(parent, exist_ok=True)
    torch.save(model.state_dict(), args.out)

    if args.out_scaler:
        sp = os.path.dirname(os.path.abspath(args.out_scaler))
        if sp:
            os.makedirs(sp, exist_ok=True)
        with open(args.out_scaler, "w", encoding="utf-8") as fh:
            json.dump(sc, fh, indent=2)
            fh.write("\n")

    print(
        f"QAT v2 trained ({len(y_tr)} train / {len(y_ev)} eval, gelu={not args.no_gelu}, res={not args.no_residual}): "
        f"eval_acc={acc * 100:.2f}% -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
