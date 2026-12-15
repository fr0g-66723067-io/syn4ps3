#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

echo "[ex05] 1/2 Unprivileged cross-OS proof (train 8-class sys model + bit-exact int8 inference)..."
go run ./examples/05-kernel-event-guard "$@"

echo
echo "[ex05] 2/2 Live Linux deployment workflow (requires root + kernel BTF + eBPF/LSM support):"
cat <<'EOF'
  # Build the binary once:
  make build

  # Record live host/kernel events into a labeled CSV dataset (audit-only, no enforcement):
  sudo ./bin/syn4ps3 sys-record --out sys_events.csv --duration 30s

  # Train the 8-class sys model (Go QAT trainer, or export CSV for PyTorch QAT):
  ./bin/syn4ps3 sys-train --dataset sys_events.csv --epochs 160 --out-weights sys_model.json
  #   OR: python tools/qat_v2.py --dataset sys_events.csv --epochs 100 --out qat_v2.pt
  #       python tools/export_weights.py --arch v2 --in qat_v2.pt --out qat_float.json
  #       ./bin/syn4ps3 v2-quantize --in qat_float.json --calib sys_events.csv --out-weights sys_model.json

  # Serve the model audit-only first and verify classifications in the logs:
  sudo ./bin/syn4ps3 sys-serve --weights sys_model.json --enforce audit --metrics-listen 127.0.0.1:9110

  # Live event watch (separate terminal, read-only observer of the pinned ringbuf):
  sudo ./bin/syn4ps3 sys-watch --count 20

  # Tighten policy thresholds / policy mask live, then move to cgroup-scoped LSM enforcement:
  sudo ./bin/syn4ps3 sys-policy --policy-mask 0xFE --conf-threshold 220
  sudo ./bin/syn4ps3 sys-serve --weights sys_model.json --enforce lsm \
    --scope-cgroup /sys/fs/cgroup/user.slice --policy-mask 0xFE --conf-threshold 220
EOF
