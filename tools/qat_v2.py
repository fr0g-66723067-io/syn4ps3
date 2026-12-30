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


def fake_quant_fixed_scale(x: torch.Tensor, step: float) -> torch.Tensor:
    return _SymInt8STE.apply(x, torch.tensor(step, dtype=x.dtype, device=x.device))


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
        z1 = self.fc1(x)
        if self.qat and self.use_gelu:
            # Match bpf/v2_core.h fixed GELU LUT scale 32.0 ([-127/32, +127/32] = [-3.97, +3.97])
            z1 = fake_quant_fixed_scale(z1, 1.0 / 32.0)
        h1 = self._act(z1)
        if self.qat:
            h1 = fake_quant_fixed_scale(h1, 1.0 / 32.0) if self.use_gelu else fake_quant_sym_int8(h1)
        z2 = self.fc2(h1)
        if self.qat and self.use_gelu:
            z2 = fake_quant_fixed_scale(z2, 1.0 / 32.0)
        h2 = self._act(z2)
        if self.use_residual:
            res = 0.5 * (h1[:, 0::2] + h1[:, 1::2])
            h2 = h2 + res
        if self.qat:
            h2 = fake_quant_fixed_scale(h2, 1.0 / 32.0) if self.use_gelu else fake_quant_sym_int8(h2)
        return self.fc3(h2)


def load_csv_dataset(
    path: str,
) -> Tuple[np.ndarray, np.ndarray, List[str], List[str], List[str]]:
    rows_x: List[List[float]] = []
    raw_labels: List[str] = []
    groups: List[str] = []
    runs: List[str] = []
    with open(path, "r", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        for row_idx, row in enumerate(reader):
            if not row or row[0].strip().startswith("#"):
                continue
            if len(row) < 65:
                continue
            if row_idx == 0:
                try:
                    float(row[0])
                except ValueError:
                    continue
            rows_x.append([float(v) for v in row[:64]])
            raw_labels.append(row[64].strip())
            groups.append(row[65].strip() if len(row) >= 66 else "")
            runs.append(row[66].strip() if len(row) >= 67 else "")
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
    return np.asarray(rows_x, dtype=np.float64), np.asarray(ys, dtype=np.int64), label_names, groups, runs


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


def _resolve_device(spec: str) -> torch.device:
    if spec == "cpu":
        return torch.device("cpu")
    if spec == "cuda":
        return torch.device("cuda")
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


def _train_one(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    epochs: int,
    lr: float,
    seed: int,
    use_gelu: bool,
    use_residual: bool,
    benign_weight: float,
    batch_size: int,
    device: torch.device,
    mask_features: List[int] | None = None,
    weight_decay: float = 1e-2,
    max_weight: float = 12.0,
) -> Syn4ps3V2QATMLP:
    torch.manual_seed(seed)
    np.random.seed(seed)
    model = Syn4ps3V2QATMLP(use_gelu=use_gelu, use_residual=use_residual, qat=True).to(device)
    mask_idx = sorted({i for i in (mask_features or []) if 0 <= i < 64})
    if mask_idx:
        with torch.no_grad():
            model.fc1.weight[:, mask_idx] = 0.0
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=float(weight_decay))
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, epochs))
    weight = torch.ones(8, dtype=torch.float32, device=device)
    weight[0] = float(benign_weight)
    loss_fn = nn.CrossEntropyLoss(weight=weight)

    X_t = torch.from_numpy(X_tr).to(device)
    if mask_idx:
        X_t = X_t.clone()
        X_t[:, mask_idx] = 0.0
    y_t = torch.from_numpy(y_tr).to(device)
    n = len(y_tr)

    w1_cap = float(max_weight)
    w23_cap = min(w1_cap, 7.5) if w1_cap > 0.0 else 0.0

    def _post_step() -> None:
        with torch.no_grad():
            if w1_cap > 0.0:
                model.fc1.weight.clamp_(-w1_cap, w1_cap)
                model.fc2.weight.clamp_(-w23_cap, w23_cap)
                model.fc3.weight.clamp_(-w23_cap, w23_cap)
            if mask_idx:
                model.fc1.weight[:, mask_idx] = 0.0

    model.train()
    if batch_size <= 0 or batch_size >= n:
        for _ in range(epochs):
            opt.zero_grad()
            loss = loss_fn(model(X_t), y_t)
            loss.backward()
            opt.step()
            _post_step()
            sched.step()
    else:
        rng = np.random.default_rng(seed)
        for _ in range(epochs):
            perm = torch.from_numpy(rng.permutation(n)).to(device)
            for start in range(0, n, batch_size):
                idx = perm[start : start + batch_size]
                opt.zero_grad()
                loss = loss_fn(model(X_t[idx]), y_t[idx])
                loss.backward()
                opt.step()
                _post_step()
            sched.step()
    model.eval()
    return model


def _eval_metrics(
    model: Syn4ps3V2QATMLP,
    X_ev: np.ndarray,
    y_ev: np.ndarray,
    conf_thresholds: List[int],
    device: torch.device,
) -> dict:
    with torch.no_grad():
        logits = model(torch.from_numpy(X_ev).to(device)).cpu()
        probs = torch.softmax(logits, dim=1)
        confs = torch.clamp(torch.round(probs.max(dim=1).values * 255.0), 0, 255).numpy().astype(np.int32)
        preds = logits.argmax(dim=1).numpy()

    acc = float((preds == y_ev).mean()) if len(y_ev) else 0.0
    ben_mask = y_ev == 0
    atk_mask = y_ev != 0
    sweep = {}
    for th in conf_thresholds:
        blocked = (preds != 0) & (confs >= th)
        ben_fp = float(blocked[ben_mask].mean()) if ben_mask.any() else 0.0
        atk_rec = float(blocked[atk_mask].mean()) if atk_mask.any() else 0.0
        sweep[str(th)] = {
            "benign_fp": ben_fp,
            "benign_fp_count": int(blocked[ben_mask].sum()) if ben_mask.any() else 0,
            "benign_total": int(ben_mask.sum()),
            "attack_recall": atk_rec,
            "attack_blocked_count": int(blocked[atk_mask].sum()) if atk_mask.any() else 0,
            "attack_total": int(atk_mask.sum()),
        }
    return {
        "eval_acc": acc,
        "benign_total": int(ben_mask.sum()),
        "attack_total": int(atk_mask.sum()),
        "threshold_sweep": sweep,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Quantization-Aware Training (QAT) for syn4ps3 v2 64->32->16->8 MLP.")
    parser.add_argument("--dataset", required=True, help="labeled 64-feature CSV dataset path (65-col or 67-col grouped)")
    parser.add_argument("--out", required=True, help="output PyTorch state_dict .pt path")
    parser.add_argument("--out-scaler", default="", help="optional output syn4ps3 Scaler JSON path")
    parser.add_argument("--epochs", type=int, default=120, help="training epochs (default 120)")
    parser.add_argument("--lr", type=float, default=1.5e-2, help="AdamW learning rate (default 0.015)")
    parser.add_argument("--batch-size", type=int, default=0, help="mini-batch size (0 = full batch; use e.g. 1024 for 50k+ rows)")
    parser.add_argument("--benign-weight", type=float, default=1.0, help="class-0 benign CrossEntropy weight (e.g. 5.0-10.0 for low FP)")
    parser.add_argument("--holdout-group", default="", help="optional comma-separated group(s) held out for eval (requires 67-col grouped CSV)")
    parser.add_argument("--holdout-run", default="", help="optional comma-separated run(s) held out for eval (requires 67-col grouped CSV)")
    parser.add_argument("--lofo", action="store_true", help="run Leave-One-Framework-Out evaluation across attack groups before final fit")
    parser.add_argument("--conf-thresholds", default="128,160,192,208,224", help="comma-separated confidence thresholds (0..255) for FP/recall report")
    parser.add_argument("--report-json", default="", help="optional path to write JSON training/LOFO evaluation report")
    parser.add_argument("--device", choices=["auto", "cpu", "cuda"], default="auto", help="compute device (default auto)")
    parser.add_argument("--seed", type=int, default=2026, help="PRNG seed")
    parser.add_argument("--no-gelu", action="store_true", help="train ReLU-only model (pair with export_weights.py --no-gelu)")
    parser.add_argument("--no-residual", action="store_true", help="disable pooled residual skip")
    parser.add_argument("--mask-features", default="", help="optional comma-separated input feature indices (0..63) zeroed in fc1.weight for exact invariance (e.g. 7 for unique_port_xor port-number invariance)")
    parser.add_argument("--weight-decay", type=float, default=1e-2, help="AdamW L2 weight decay (default 0.01)")
    parser.add_argument("--max-weight", type=float, default=12.0, help="per-step weight bound for power-of-2 shift stability (fc1<=max_weight, fc2/fc3<=min(max_weight,7.5); 0 disables)")
    args = parser.parse_args()

    device = _resolve_device(args.device)
    conf_ths = [int(t.strip()) for t in args.conf_thresholds.split(",") if t.strip()]
    mask_features = [int(i.strip()) for i in args.mask_features.split(",") if i.strip()]
    for idx in mask_features:
        if idx < 0 or idx >= 64:
            raise ValueError(f"--mask-features index out of range 0..63: {idx}")

    X_raw, y_all, labels, groups, runs = load_csv_dataset(args.dataset)
    groups_arr = np.asarray(groups, dtype=object)
    runs_arr = np.asarray(runs, dtype=object)
    has_groups = any(bool(g) for g in groups)

    report: dict = {
        "dataset": os.path.abspath(args.dataset),
        "total_rows": int(len(y_all)),
        "benign_weight": float(args.benign_weight),
        "epochs": int(args.epochs),
        "batch_size": int(args.batch_size),
        "mask_features": mask_features,
        "device": str(device),
    }

    if args.lofo:
        if not has_groups:
            raise ValueError("--lofo requires a 67-column grouped CSV (f0..f63,label,group,run)")
        atk_groups = sorted(set(g for g, y in zip(groups, y_all) if y != 0 and g))
        ben_runs = sorted(set(r for r, y in zip(runs, y_all) if y == 0 and r))
        lofo_folds = {}
        for fold_idx, fw in enumerate(atk_groups):
            ev_mask = groups_arr == fw
            if ben_runs:
                hold_ben_run = ben_runs[fold_idx % len(ben_runs)]
                ev_mask = ev_mask | ((y_all == 0) & (runs_arr == hold_ben_run))
            tr_mask = ~ev_mask
            sc_f = fit_scaler(X_raw[tr_mask], labels)
            m_f = _train_one(
                apply_scaler(X_raw[tr_mask], sc_f),
                y_all[tr_mask],
                args.epochs,
                args.lr,
                args.seed + fold_idx,
                not args.no_gelu,
                not args.no_residual,
                args.benign_weight,
                args.batch_size,
                device,
                mask_features=mask_features,
                weight_decay=args.weight_decay,
                max_weight=args.max_weight,
            )
            lofo_folds[fw] = _eval_metrics(m_f, apply_scaler(X_raw[ev_mask], sc_f), y_all[ev_mask], conf_ths, device)
        report["lofo"] = lofo_folds

    hold_groups = {g.strip() for g in args.holdout_group.split(",") if g.strip()}
    hold_runs = {r.strip() for r in args.holdout_run.split(",") if r.strip()}
    if hold_groups or hold_runs:
        if not has_groups:
            raise ValueError("--holdout-group/--holdout-run require a 67-column grouped CSV")
        ev_mask = np.zeros(len(y_all), dtype=bool)
        if hold_groups:
            ev_mask |= np.isin(groups_arr, list(hold_groups))
        if hold_runs:
            ev_mask |= np.isin(runs_arr, list(hold_runs))
        tr_mask = ~ev_mask
        if not tr_mask.any() or not ev_mask.any():
            raise ValueError("holdout mask left empty train or eval split")
        X_tr_raw, y_tr = X_raw[tr_mask], y_all[tr_mask]
        X_ev_raw, y_ev = X_raw[ev_mask], y_all[ev_mask]
    else:
        rng = np.random.default_rng(args.seed)
        perm = rng.permutation(len(y_all))
        X_raw_p, y_all_p = X_raw[perm], y_all[perm]
        split = max(1, int(0.8 * len(y_all_p)))
        if split == len(y_all_p):
            X_tr_raw, y_tr, X_ev_raw, y_ev = X_raw_p, y_all_p, X_raw_p, y_all_p
        else:
            X_tr_raw, y_tr = X_raw_p[:split], y_all_p[:split]
            X_ev_raw, y_ev = X_raw_p[split:], y_all_p[split:]

    sc = fit_scaler(X_tr_raw, labels)
    X_tr = apply_scaler(X_tr_raw, sc)
    X_ev = apply_scaler(X_ev_raw, sc)

    model = _train_one(
        X_tr,
        y_tr,
        args.epochs,
        args.lr,
        args.seed,
        not args.no_gelu,
        not args.no_residual,
        args.benign_weight,
        args.batch_size,
        device,
        mask_features=mask_features,
        weight_decay=args.weight_decay,
        max_weight=args.max_weight,
    )
    metrics = _eval_metrics(model, X_ev, y_ev, conf_ths, device)
    report["eval"] = metrics
    acc = metrics["eval_acc"]

    parent = os.path.dirname(os.path.abspath(args.out))
    if parent:
        os.makedirs(parent, exist_ok=True)
    torch.save({k: v.cpu() for k, v in model.state_dict().items()}, args.out)

    if args.out_scaler:
        sp = os.path.dirname(os.path.abspath(args.out_scaler))
        if sp:
            os.makedirs(sp, exist_ok=True)
        with open(args.out_scaler, "w", encoding="utf-8") as fh:
            json.dump(sc, fh, indent=2)
            fh.write("\n")

    if args.report_json:
        rp = os.path.dirname(os.path.abspath(args.report_json))
        if rp:
            os.makedirs(rp, exist_ok=True)
        with open(args.report_json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")

    print(
        f"QAT v2 trained ({len(y_tr)} train / {len(y_ev)} eval, gelu={not args.no_gelu}, res={not args.no_residual}, "
        f"benign_weight={args.benign_weight}): eval_acc={acc * 100:.2f}% -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
