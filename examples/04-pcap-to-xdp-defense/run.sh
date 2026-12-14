#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
BIN="${SYN4PS3_BIN:-$ROOT/bin/syn4ps3}"
OUT_DIR="${OUT_DIR:-$(mktemp -d /tmp/syn4ps3-ex04-XXXXXX)}"
SRV_PID=""

cleanup() {
  if [[ -n "${SRV_PID}" ]] && kill -0 "${SRV_PID}" 2>/dev/null; then
    kill -TERM "${SRV_PID}" 2>/dev/null || true
    wait "${SRV_PID}" 2>/dev/null || true
  fi
  rm -rf "$OUT_DIR"
}
trap cleanup EXIT

if [[ ! -x "$PY" ]]; then
  echo "error: Python env $PY not found. Run 'make python-env' first." >&2
  exit 1
fi
if [[ ! -x "$BIN" ]]; then
  (cd "$ROOT" && make build)
fi

echo "[ex04] 1/6 Generating multi-class PCAPNG capture..."
"$PY" "$ROOT/examples/04-pcap-to-xdp-defense/gen_pcapng.py" \
  --out "$OUT_DIR/traffic.pcapng" --labels-out "$OUT_DIR/ip_labels.txt"
IP_LABELS="$(cat "$OUT_DIR/ip_labels.txt")"

echo "[ex04] 2/6 Extracting kernel-exact 64-D v2 flow features via syn4ps3 v2-extract-pcap..."
"$BIN" v2-extract-pcap \
  --in "$OUT_DIR/traffic.pcapng" \
  --out "$OUT_DIR/flows.csv" \
  --ip-labels "$IP_LABELS" \
  --stride 4 --min-packets 4

echo "[ex04] 3/6 Running PyTorch Quantization-Aware Training (tools/qat_v2.py)..."
"$PY" "$ROOT/tools/qat_v2.py" \
  --dataset "$OUT_DIR/flows.csv" \
  --epochs 100 \
  --out "$OUT_DIR/qat_v2.pt" \
  --out-scaler "$OUT_DIR/qat_scaler.json"

echo "[ex04] 4/6 Exporting PyTorch weights and quantizing for XDP..."
"$PY" "$ROOT/tools/export_weights.py" --arch v2 --in "$OUT_DIR/qat_v2.pt" --out "$OUT_DIR/qat_float.json"
"$BIN" v2-quantize \
  --in "$OUT_DIR/qat_float.json" \
  --calib "$OUT_DIR/flows.csv" \
  --scaler "$OUT_DIR/qat_scaler.json" \
  --out-weights "$OUT_DIR/model_xdp.json"

echo "[ex04] 5/6 Starting v2-serve-udp with Prometheus /metrics and generated 0600 key..."
"$BIN" keygen --out "$OUT_DIR/swarm.key"
"$BIN" v2-serve-udp \
  --listen 127.0.0.1:29994 \
  --model0 "$OUT_DIR/model_xdp.json" \
  --policy-mask 0x06 \
  --auth-key-file "$OUT_DIR/swarm.key" \
  --metrics-listen 127.0.0.1:29114 >"$OUT_DIR/srv.log" 2>&1 &
SRV_PID=$!
sleep 0.3

echo "[ex04] 6/6 Scoring flows via pkg/syn4ps3 + scraping Prometheus /metrics..."
(cd "$ROOT" && go run ./examples/04-pcap-to-xdp-defense \
  --addr 127.0.0.1:29994 \
  --metrics-url http://127.0.0.1:29114/metrics \
  --model "$OUT_DIR/model_xdp.json" \
  --dataset "$OUT_DIR/flows.csv")
