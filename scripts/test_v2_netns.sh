#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_v2_netns.sh must be run as root (e.g. sudo ./scripts/test_v2_netns.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

NS_TX="syn-v2-tx"
NS_RX="syn-v2-rx"
VETH_TX="veth-v2-tx"
VETH_RX="veth-v2-rx"
IP_TX="10.99.4.1"
IP_RX="10.99.4.2"
BPFFS_MNT="/run/syn4ps3-v2-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/maps"
XDP_MODE="${XDP_MODE:-driver}"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-v2.XXXXXX)"
chmod 0700 "${RUN_DIR}"
SERVE_LOG="${RUN_DIR}/serve.log"
STUB_LOG="${RUN_DIR}/stub.log"
ADAPT_LOG="${RUN_DIR}/adapt.log"
STUB_READY="${RUN_DIR}/stub-ready"
AUTH_KEY_FILE="${RUN_DIR}/auth.key"
BAD_KEY_FILE="${RUN_DIR}/bad.key"
printf '%s\n' "000102030405060708090a0b0c0d0e0f" > "${AUTH_KEY_FILE}"
printf '%s\n' "ffffffffffffffffffffffffffffffff" > "${BAD_KEY_FILE}"
chmod 0600 "${AUTH_KEY_FILE}" "${BAD_KEY_FILE}"
SERVE_PID=""
STUB_PID=""
ADAPT_PID=""

cleanup() {
    local rc=$?
    for pid in "${ADAPT_PID}" "${SERVE_PID}" "${STUB_PID}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${PIN_DIR}" 2>/dev/null || true
    if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
        umount "${BPFFS_MNT}" 2>/dev/null || true
    fi
    rmdir "${BPFFS_MNT}" 2>/dev/null || true
    ip netns del "${NS_TX}" 2>/dev/null || true
    ip netns del "${NS_RX}" 2>/dev/null || true
    ip link del "${VETH_TX}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- v2 serve log ---" >&2; cat "${SERVE_LOG}" >&2 || true
        echo "--- v2 stub log ---" >&2; cat "${STUB_LOG}" >&2 || true
        [[ -f "${ADAPT_LOG}" ]] && { echo "--- v2 adapt log ---" >&2; cat "${ADAPT_LOG}" >&2 || true; }
    fi
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

ip netns del "${NS_TX}" 2>/dev/null || true
ip netns del "${NS_RX}" 2>/dev/null || true
ip link del "${VETH_TX}" 2>/dev/null || true

echo "[1/10] Setting up v2 namespaces (${NS_TX} <-> ${NS_RX}) and attaching 4-stage tail-call XDP engine (3 models, mode=${XDP_MODE})..."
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
    [[ -e "${STUB_READY}" ]] || { echo "error: timed out waiting for v2 stub" >&2; exit 1; }
fi

ip netns exec "${NS_RX}" "${BIN}" v2-serve \
    --iface "${VETH_RX}" \
    --mode "${XDP_MODE}" \
    --model0 "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --model1 "${ROOT_DIR}/testdata/v2_weights_1.json" \
    --model2 "${ROOT_DIR}/testdata/v2_flow_model.json" \
    --policy-mask 0x02 \
    --auth-key-file "${AUTH_KEY_FILE}" \
    --pin-dir "${PIN_DIR}" >"${SERVE_LOG}" 2>&1 &
SERVE_PID=$!

for _ in $(seq 1 50); do
    [[ -e "${PIN_DIR}/v2_stats_map" ]] && break
    kill -0 "${SERVE_PID}" 2>/dev/null || { echo "error: v2-serve exited prematurely" >&2; exit 1; }
    sleep 0.05
done
[[ -e "${PIN_DIR}/v2_stats_map" ]] || { echo "error: timed out waiting for v2 maps" >&2; exit 1; }

echo "[2/10] Testing in-band control opcodes (OP_PING, OP_STATS) answered directly by XDP..."
ip netns exec "${NS_TX}" "${BIN}" v2-send --addr "${IP_RX}:9998" --op ping --model-id 0
ip netns exec "${NS_TX}" "${BIN}" v2-send --addr "${IP_RX}:9998" --op stats --model-id 0

echo "[3/10] Verifying 3-layer residual GELU MLP (64->32->16->8, 2,688 MACs) + multi-model routing..."
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op infer --model-id 0 \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" \
    --weights "${ROOT_DIR}/testdata/v2_weights_0.json"

ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op infer --model-id 1 --sample-idx 0 \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" \
    --weights "${ROOT_DIR}/testdata/v2_weights_1.json"

echo "[4/10] Verifying 4x batched inference (OP_BATCH_INFER = 10,752 MACs across 12 tail calls in 1 UDP packet)..."
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op batch --batch-len 4 --model-id 0 \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" \
    --weights "${ROOT_DIR}/testdata/v2_weights_0.json"

echo "[5/10] Verifying explicit OP_POLICY_ENFORCE (drop class 1 burst_ddos, allow class 0)..."
IDX_CLS0="$(python3 -c 'import json, sys; s=json.load(open(sys.argv[1])); print(next(i for i,x in enumerate(s) if x["label"]==0))' "${ROOT_DIR}/testdata/v2_samples.json")"
IDX_CLS1="$(python3 -c 'import json, sys; s=json.load(open(sys.argv[1])); print(next(i for i,x in enumerate(s) if x["label"]==1))' "${ROOT_DIR}/testdata/v2_samples.json")"

ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op policy --model-id 0 --sample-idx "${IDX_CLS0}" \
    --samples "${ROOT_DIR}/testdata/v2_samples.json"

if ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op policy --model-id 0 --sample-idx "${IDX_CLS1}" \
    --retries 1 --timeout 120ms \
    --samples "${ROOT_DIR}/testdata/v2_samples.json" >/dev/null 2>&1; then
    echo "error: expected policy_mask=0x02 to XDP_DROP class 1 sample" >&2
    exit 1
fi
echo "  confirmed XDP_DROP on class 1 (burst_ddos)"

echo "[6/10] Verifying SipHash-2-4 authenticated OP_WEIGHT_DELTA + replay guard..."
if ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op delta --model-id 0 \
    --auth-key-file "${BAD_KEY_FILE}" --update-seq 1 --neuron 7 --bias-delta 500000 \
    --retries 0 --timeout 120ms >/dev/null 2>&1; then
    echo "error: wrong SipHash key should have been dropped" >&2
    exit 1
fi

ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op delta --model-id 0 \
    --auth-key-file "${AUTH_KEY_FILE}" --update-seq 1 --neuron 7 --bias-delta 500000

if ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op delta --model-id 0 \
    --auth-key-file "${AUTH_KEY_FILE}" --update-seq 1 --neuron 7 --bias-delta 500000 \
    --retries 0 --timeout 120ms >/dev/null 2>&1; then
    echo "error: replayed update_seq=1 should have been dropped" >&2
    exit 1
fi

post_delta="$(ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op infer --model-id 0 \
    --sample-idx "${IDX_CLS0}" --samples "${ROOT_DIR}/testdata/v2_samples.json")"
echo "  post-delta infer: ${post_delta}"
grep -q "slot=1" <<<"${post_delta}"
grep -q "pred=7(crypto_miner)" <<<"${post_delta}"

echo "[7/10] Enabling autonomous inline XDP flow defense via SipHash OP_POLICY_SET (model2=flow-calibrated, mask=0x06)..."
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op policy-set --model-id 0 \
    --auth-key-file "${AUTH_KEY_FILE}" --update-seq 2 \
    --policy-mask 0x06 --inline-enforce --eval-stride 6 --conf-threshold 50 --inline-model-id 2

# Benign steady pings (30ms interval) must classify as benign_web and PASS cleanly!
ip netns exec "${NS_TX}" ping -c 8 -i 0.03 -W 1 "${IP_RX}" >/dev/null
echo "  benign steady ICMP flow (8 pings) PASSED autonomous inline ML check:"
ip netns exec "${NS_RX}" "${BIN}" v2-flows --pin-dir "${PIN_DIR}"

echo "[8/10] Launching live port-scan burst + closed-loop v2-adapt controller (Observe ringbuf -> SipHash OP_WEIGHT_DELTA)..."
# Reset flow state first via SipHash OP_FLOW_RESET so the scan starts fresh
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op flow-reset --model-id 0 \
    --auth-key-file "${AUTH_KEY_FILE}" --update-seq 3 --target-ip "${IP_TX}"

# Run v2-adapt in NS_TX (needs UDP reachability to IP_RX:9998) reading shared bpffs PIN_DIR!
ip netns exec "${NS_TX}" "${BIN}" v2-adapt \
    --pin-dir "${PIN_DIR}" \
    --addr "${IP_RX}:9998" \
    --auth-key-file "${AUTH_KEY_FILE}" \
    --model-id 1 \
    --trigger-action inline_drop \
    --target-neuron 2 \
    --bias-delta 150000 \
    --start-update-seq 10 \
    --max-updates 1 \
    --timeout 8s >"${ADAPT_LOG}" 2>&1 &
ADAPT_PID=$!
sleep 0.15

# Fire a real live multi-port UDP scan burst from NS_TX to NS_RX
ip netns exec "${NS_TX}" python3 -c '
import socket, sys, time
ip_rx = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for p in range(15000, 15025):
    s.sendto(b"P"*32, (ip_rx, p))
    time.sleep(0.0004)
' "${IP_RX}"

wait "${ADAPT_PID}"
ADAPT_PID=""
echo "  closed-loop controller output:"
cat "${ADAPT_LOG}"

flows_after_scan="$(ip netns exec "${NS_RX}" "${BIN}" v2-flows --pin-dir "${PIN_DIR}")"
echo "  flow table after autonomous inline drop:"
echo "  ${flows_after_scan}"
grep -q "verdict=DROP" <<<"${flows_after_scan}" || { echo "error: expected verdict=DROP on port-scan flow" >&2; exit 1; }

# Verify subsequent ping from the blocked flow IS DROPPED autonomously by XDP!
if ip netns exec "${NS_TX}" ping -c 2 -i 0.05 -W 1 "${IP_RX}" >/dev/null 2>&1; then
    echo "error: expected blocked flow to be dropped by XDP, but ping succeeded" >&2
    exit 1
fi
echo "  confirmed live pings from blocked scanner IP are autonomously XDP_DROPped!"

echo "[9/10] Unblocking flow live via SipHash OP_FLOW_RESET and verifying connectivity restores immediately..."
ip netns exec "${NS_TX}" "${BIN}" v2-send \
    --addr "${IP_RX}:9998" --op flow-reset --model-id 0 \
    --auth-key-file "${AUTH_KEY_FILE}" --update-seq 4 --target-ip "${IP_TX}"

ip netns exec "${NS_TX}" ping -c 2 -i 0.05 -W 1 "${IP_RX}" >/dev/null
echo "  connectivity restored immediately after SipHash OP_FLOW_RESET"

echo "[10/10] Benchmarking v2 3-layer tail-call MLP (single vs 4x batched = 10,752 MACs/pkt)..."
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-3layer-b1" --addr "${IP_RX}:9998" --count 1000 --warmup 50 --batch-len 1 --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-3layer-b4" --addr "${IP_RX}:9998" --count 1000 --warmup 50 --batch-len 4 --samples "${ROOT_DIR}/testdata/v2_samples.json"

echo "--- final v2 kernel stats ---"
ip netns exec "${NS_RX}" "${BIN}" v2-stats --pin-dir "${PIN_DIR}"
echo "ALL V2 AUTONOMOUS INLINE-DEFENSE & SIPHASH CHECKS PASSED (mode=${XDP_MODE})"
