#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_v2_netns.sh must be run as root (e.g. sudo ./scripts/test_v2_netns.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
NS_TX="syn-v2-tx"
NS_RX="syn-v2-rx"
VETH_TX="veth-v2-tx"
VETH_RX="veth-v2-rx"
IP_TX="10.99.4.1"
IP_RX="10.99.4.2"
BPFFS_MNT="/run/syn4ps3-v2-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/maps"
XDP_MODE="${XDP_MODE:-driver}"
SERVE_LOG="$(mktemp /tmp/syn4ps3-v2-serve.XXXXXX.log)"
STUB_LOG="$(mktemp /tmp/syn4ps3-v2-stub.XXXXXX.log)"
STUB_READY="/tmp/syn4ps3-v2-stub-ready-$$"
SERVE_PID=""
STUB_PID=""

if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

cleanup() {
    local rc=$?
    for pid in "${SERVE_PID}" "${STUB_PID}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${PIN_DIR}" "${STUB_READY}" 2>/dev/null || true
    if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
        umount "${BPFFS_MNT}" 2>/dev/null || true
    fi
    rmdir "${BPFFS_MNT}" 2>/dev/null || true
    ip netns del "${NS_TX}" 2>/dev/null || true
    ip netns del "${NS_RX}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- v2 serve log ---" >&2; cat "${SERVE_LOG}" >&2 || true
        echo "--- v2 stub log ---" >&2; cat "${STUB_LOG}" >&2 || true
    fi
    rm -f "${SERVE_LOG}" "${STUB_LOG}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

ip netns del "${NS_TX}" 2>/dev/null || true
ip netns del "${NS_RX}" 2>/dev/null || true

echo "[1/8] Setting up v2 namespaces (${NS_TX} <-> ${NS_RX}) and attaching 4-stage tail-call XDP engine (mode=${XDP_MODE})..."
ip netns add "${NS_TX}"
ip netns add "${NS_RX}"
ip link add "${VETH_TX}" type veth peer name "${VETH_RX}"
ip link set "${VETH_TX}" netns "${NS_TX}"
ip link set "${VETH_RX}" netns "${NS_RX}"

ip -n "${NS_TX}" link set lo up
ip -n "${NS_RX}" link set lo up
ip -n "${NS_TX}" addr add "${IP_TX}/24" dev "${VETH_TX}"
ip -n "${NS_RX}" addr add "${IP_RX}/24" dev "${VETH_RX}"
ip -n "${NS_TX}" link set "${VETH_TX}" up
ip -n "${NS_RX}" link set "${VETH_RX}" up
ip netns exec "${NS_TX}" ping -c 1 -W 2 "${IP_RX}" >/dev/null

if [[ "${XDP_MODE}" == "driver" ]]; then
    ip netns exec "${NS_TX}" "${BIN}" stub --iface "${VETH_TX}" --mode driver --ready-file "${STUB_READY}" >"${STUB_LOG}" 2>&1 &
    STUB_PID=$!
    for _ in $(seq 1 50); do [[ -e "${STUB_READY}" ]] && break; sleep 0.05; done
fi

ip netns exec "${NS_RX}" "${BIN}" v2-serve \
    --iface "${VETH_RX}" \
    --mode "${XDP_MODE}" \
    --model0 "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --model1 "${ROOT_DIR}/testdata/v2_weights_1.json" \
    --policy-mask 0x02 \
    --auth-token 0x53594E35 \
    --pin-dir "${PIN_DIR}" >"${SERVE_LOG}" 2>&1 &
SERVE_PID=$!

for _ in $(seq 1 50); do
    [[ -e "${PIN_DIR}/v2_stats_map" ]] && break
    kill -0 "${SERVE_PID}" 2>/dev/null || { echo "error: v2-serve exited prematurely" >&2; exit 1; }
    sleep 0.05
done
[[ -e "${PIN_DIR}/v2_stats_map" ]] || { echo "error: timed out waiting for v2 maps" >&2; exit 1; }

echo "[2/8] Testing in-band control opcodes (OP_PING, OP_STATS) answered directly by XDP..."
ip netns exec "${NS_TX}" "${BIN}" v2-send --addr "${IP_RX}:9998" --op ping --model-id 0
ip netns exec "${NS_TX}" "${BIN}" v2-send --addr "${IP_RX}:9998" --op stats --model-id 0

echo "[3/8] Verifying 3-layer residual GELU MLP (64->32->16->8, 2,688 MACs) + multi-model routing..."
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" \
    --op infer \
    --model-id 0 \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" \
    --weights "${ROOT_DIR}/testdata/v2_weights_0.json"

ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" \
    --op infer \
    --model-id 1 \
    --sample-idx 0 \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" \
    --weights "${ROOT_DIR}/testdata/v2_weights_1.json"

echo "[4/8] Verifying 4x batched inference (OP_BATCH_INFER = 10,752 MACs across 12 tail calls in 1 UDP packet)..."
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" \
    --op batch \
    --batch-len 4 \
    --model-id 0 \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" \
    --weights "${ROOT_DIR}/testdata/v2_weights_0.json"

echo "[5/8] Verifying ML-driven XDP verdict enforcement (OP_POLICY_ENFORCE: drop class 1 burst_ddos, allow class 0)..."
# Find first index with label=0 and label=1 in testdata/v2_samples.json
IDX_CLS0="$(python3 -c 'import json; s=json.load(open("'"${ROOT_DIR}/testdata/v2_samples.json"'")); print(next(i for i,x in enumerate(s) if x["label"]==0))')"
IDX_CLS1="$(python3 -c 'import json; s=json.load(open("'"${ROOT_DIR}/testdata/v2_samples.json"'")); print(next(i for i,x in enumerate(s) if x["label"]==1))')"

ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" \
    --op policy \
    --model-id 0 \
    --sample-idx "${IDX_CLS0}" \
    --samples "${ROOT_DIR}/testdata/v2_samples.json"

if ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" \
    --op policy \
    --model-id 0 \
    --sample-idx "${IDX_CLS1}" \
    --retries 1 \
    --timeout 120ms \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" >/dev/null 2>&1; then
    echo "error: expected policy_mask=0x02 to XDP_DROP class 1 sample, but got reply" >&2
    exit 1
fi
echo "  confirmed XDP_DROP on class 1 (burst_ddos) via OP_POLICY_ENFORCE"

echo "[6/8] Generating live background traffic and verifying temporal flow extraction (OP_FLOW_INFER)..."
ip netns exec "${NS_TX}" ping -c 5 -i 0.02 "${IP_RX}" >/dev/null
ip netns exec "${NS_TX}" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for p in range(12000, 12015):
    s.sendto(b"A"*64, ("'"${IP_RX}"'", p))
'
flow_out="$(ip netns exec "${NS_TX}" "${BIN}" v2-send --addr "${IP_RX}:9998" --op flow --model-id 0)"
echo "  ${flow_out}"
if grep -q "flow_pkts=0 " <<<"${flow_out}"; then
    echo "error: expected live flow_pkts > 0" >&2
    exit 1
fi

echo "[7/8] Verifying authenticated in-band online micro-update (OP_WEIGHT_DELTA) + replay guard + v2 ringbuf watch..."
RB_LOG="$(mktemp /tmp/syn4ps3-v2-rb.XXXXXX.jsonl)"
ip netns exec "${NS_RX}" "${BIN}" v2-watch --pin-dir "${PIN_DIR}" --count 3 --timeout 5s --json >"${RB_LOG}" &
WATCH_PID=$!
sleep 0.1

# Bad token must be dropped
if ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op delta --model-id 0 \
    --auth-token 0xDEADBEEF --update-seq 1 --neuron 7 --bias-delta 500000 \
    --retries 0 --timeout 120ms >/dev/null 2>&1; then
    echo "error: bad auth token should have been dropped" >&2
    exit 1
fi

# Valid token flips slot 0 -> 1 atomically in XDP
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op delta --model-id 0 \
    --auth-token 0x53594E35 --update-seq 1 --neuron 7 --bias-delta 500000

# Replay of update_seq=1 must be dropped
if ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op delta --model-id 0 \
    --auth-token 0x53594E35 --update-seq 1 --neuron 7 --bias-delta 500000 \
    --retries 0 --timeout 120ms >/dev/null 2>&1; then
    echo "error: replayed update_seq=1 should have been dropped" >&2
    exit 1
fi

# Post-update inference on class 0 sample now shifts to class 7 (crypto_miner) on slot=1
post_delta="$(ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op infer --model-id 0 \
    --sample-idx "${IDX_CLS0}" --samples "${ROOT_DIR}/testdata/v2_samples.json")"
echo "  post-delta infer: ${post_delta}"
grep -q "slot=1" <<<"${post_delta}" || { echo "error: expected slot=1 after OP_WEIGHT_DELTA" >&2; exit 1; }
grep -q "pred=7(crypto_miner)" <<<"${post_delta}" || { echo "error: expected pred=7 after bias delta" >&2; exit 1; }

wait "${WATCH_PID}"
echo "  v2 ringbuf streamed $(wc -l < "${RB_LOG}") events (sample: $(head -n1 "${RB_LOG}"))"
rm -f "${RB_LOG}"

echo "[8/8] Benchmarking v2 3-layer tail-call MLP (single vs 4x batched = 10,752 MACs/pkt)..."
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-3layer-b1" --addr "${IP_RX}:9998" --count 1000 --warmup 50 --batch-len 1 --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-3layer-b4" --addr "${IP_RX}:9998" --count 1000 --warmup 50 --batch-len 4 --samples "${ROOT_DIR}/testdata/v2_samples.json"

echo "--- final v2 kernel stats ---"
ip netns exec "${NS_RX}" "${BIN}" v2-stats --pin-dir "${PIN_DIR}"
echo "ALL V2 SCALABLE XDP ENGINE CHECKS PASSED (mode=${XDP_MODE})"
