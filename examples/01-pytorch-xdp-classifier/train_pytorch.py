#!/usr/bin/env python3
"""Train a PyTorch 64->32->16->8 residual GELU network-flow classifier matching
syn4ps3's bpf/v2_core.h topology, then save:
  - model.pt     : PyTorch state_dict for tools/export_weights.py
  - scaler.json  : syn4ps3 Scaler JSON (zscore mapping +-3 sigma -> +-127 int8)
  - calib.csv    : held-out raw float calibration + evaluation dataset
"""

from __future__ import annotations

import argparse
import json
import os
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

CLASSES = [
    "benign_web",
    "burst_ddos",
    "port_scan",
    "exfil_tunnel",
    "dns_amp",
    "c2_beacon",
    "lateral_smb",
    "crypto_miner",
]


class Syn4ps3V2MLP(nn.Module):
    """Exact float counterpart of bpf/v2_core.h (64 -> 32 -> 16 -> 8, GELU + pooled residual)."""

    def __init__(self) -> None:
        super().__init__()
        self.fc1 = nn.Linear(64, 32)
        self.fc2 = nn.Linear(32, 16)
        self.fc3 = nn.Linear(16, 8)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h1 = F.gelu(self.fc1(x))
        # Pooled 2:1 residual skip matching bpf/v2_core.h: h2[j] += (h1[2*j] + h1[2*j+1]) >> 1
        res = 0.5 * (h1[:, 0::2] + h1[:, 1::2])
        h2 = F.gelu(self.fc2(h1) + res)
        return self.fc3(h2)


def generate_flow_dataset(per_class: int, seed: int) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    n_classes = len(CLASSES)
    dim = 64
    xs = []
    ys = []

    # Build distinct multi-scale raw telemetry signatures (packet rates, byte sizes,
    # inter-arrival timings, entropy, SYN/ACK ratios, port diversity) per traffic class.
    base_scale = np.linspace(10.0, 500.0, dim)
    for c in range(n_classes):
        centroid = np.full(dim, -0.35, dtype=np.float64)
        # Primary 8-feature block plus secondary cross-feature harmonic
        centroid[c * 8 : (c + 1) * 8] = 1.65
        centroid[((c + 3) % n_classes) * 8 : ((c + 3) % n_classes) * 8 + 4] = 0.65
        samples = (centroid + rng.normal(0.0, 0.35, size=(per_class, dim))) * base_scale
        xs.append(samples)
        ys.append(np.full(per_class, c, dtype=np.int64))

    X = np.vstack(xs)
    y = np.concatenate(ys)
    perm = rng.permutation(len(y))
    return X[perm], y[perm]


def fit_zscore_scaler(X: np.ndarray) -> dict:
    mean = X.mean(axis=0)
    std = X.std(axis=0)
    scale = np.where(std > 1e-6, 3.0 * std, 1.0)
    return {
        "mode": "zscore",
        "dim": int(X.shape[1]),
        "center": [float(v) for v in mean],
        "scale": [float(v) for v in scale],
        "labels": CLASSES,
    }


def apply_scaler_float(X: np.ndarray, sc: dict) -> np.ndarray:
    center = np.asarray(sc["center"], dtype=np.float64)
    scale = np.asarray(sc["scale"], dtype=np.float64)
    q = np.clip(np.rint(((X - center) / scale) * 127.0), -128.0, 127.0)
    return (q / 127.0).astype(np.float32)


def write_csv(path: str, X: np.ndarray, y: np.ndarray) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        header = ",".join(f"f{i}" for i in range(X.shape[1])) + ",label\n"
        fh.write(header)
        for row, cls in zip(X, y):
            vals = ",".join(f"{v:.4f}" for v in row)
            fh.write(f"{vals},{CLASSES[int(cls)]}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Train PyTorch 64->32->16->8 residual GELU classifier for syn4ps3 XDP.")
    parser.add_argument("--out-dir", required=True, help="output directory for model.pt, scaler.json, calib.csv")
    parser.add_argument("--epochs", type=int, default=120, help="training epochs (default 120)")
    parser.add_argument("--seed", type=int, default=2026, help="PRNG seed")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    X_raw, y_all = generate_flow_dataset(per_class=80, seed=args.seed)
    split = int(0.8 * len(y_all))
    X_tr_raw, y_tr = X_raw[:split], y_all[:split]
    X_ev_raw, y_ev = X_raw[split:], y_all[split:]

    scaler = fit_zscore_scaler(X_tr_raw)
    X_tr = torch.from_numpy(apply_scaler_float(X_tr_raw, scaler))
    y_tr_t = torch.from_numpy(y_tr)
    X_ev = torch.from_numpy(apply_scaler_float(X_ev_raw, scaler))
    y_ev_t = torch.from_numpy(y_ev)

    model = Syn4ps3V2MLP()
    opt = torch.optim.AdamW(model.parameters(), lr=2e-2, weight_decay=1e-3)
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

    pt_path = os.path.join(args.out_dir, "model.pt")
    sc_path = os.path.join(args.out_dir, "scaler.json")
    csv_path = os.path.join(args.out_dir, "calib.csv")

    torch.save(model.state_dict(), pt_path)
    with open(sc_path, "w", encoding="utf-8") as fh:
        json.dump(scaler, fh, indent=2)
        fh.write("\n")
    write_csv(csv_path, X_ev_raw, y_ev)

    print(
        f"trained PyTorch Syn4ps3V2MLP (64->32->16->8 GELU+Res): "
        f"eval_acc={acc * 100:.2f}% ({len(y_ev)} samples) -> {pt_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
