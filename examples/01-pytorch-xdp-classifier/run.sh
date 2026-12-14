#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
BIN="${SYN4PS3_BIN:-$ROOT/bin/syn4ps3}"
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/syn4ps3-ex01-XXXXXX)}"
KEEP_OUT="${KEEP_OUT:-0}"

if [[ "$KEEP_OUT" != "1" ]]; then
  trap 'rm -rf "$OUT_DIR"' EXIT
fi

if [[ ! -x "$PY" ]]; then
  echo "error: Python env $PY not found. Run 'make python-env' first." >&2
  exit 1
fi
if [[ ! -x "$BIN" ]]; then
  echo "[ex01] building $BIN..."
  (cd "$ROOT" && make build)
fi

echo "[ex01] 1/4 Training PyTorch 64->32->16->8 residual GELU classifier..."
"$PY" "$ROOT/examples/01-pytorch-xdp-classifier/train_pytorch.py" --out-dir "$OUT_DIR"

echo "[ex01] 2/4 Exporting PyTorch state_dict -> FloatV2Weights JSON..."
"$PY" "$ROOT/tools/export_weights.py" --arch v2 --in "$OUT_DIR/model.pt" --out "$OUT_DIR/model_float.json"

echo "[ex01] 3/4 Quantizing to XDP int8/int32 weights with calibration parity..."
"$BIN" v2-quantize \
  --in "$OUT_DIR/model_float.json" \
  --calib "$OUT_DIR/calib.csv" \
  --scaler "$OUT_DIR/scaler.json" \
  --out-weights "$OUT_DIR/model_xdp.json"

echo "[ex01] 4/4 Running Go SDK (pkg/syn4ps3) batched inference + policy enforcement..."
(cd "$ROOT" && go run ./examples/01-pytorch-xdp-classifier \
  --model "$OUT_DIR/model_xdp.json" \
  --scaler "$OUT_DIR/scaler.json" \
  --csv "$OUT_DIR/calib.csv" \
  "$@")
