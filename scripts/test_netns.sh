#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_netns.sh must be run as root (e.g. sudo ./scripts/test_netns.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

NS_TX="syn-tx"
NS_RX="syn-rx"
VETH_TX="veth-tx"
VETH_RX="veth-rx"
IP_TX="10.99.0.1"
IP_RX="10.99.0.2"
BPFFS_MNT="/run/syn4ps3-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/maps"
XDP_MODE="${XDP_MODE:-driver}"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-netns.XXXXXX)"
chmod 0700 "${RUN_DIR}"
SERVE_LOG="${RUN_DIR}/serve.log"
STUB_LOG="${RUN_DIR}/stub.log"
STUB_READY="${RUN_DIR}/stub-ready"
RB_LOG="${RUN_DIR}/ringbuf.jsonl"
SERVE_PID=""
STUB_PID=""
WATCH_PID=""

cleanup() {
    local rc=$?
    for pid in "${WATCH_PID}" "${SERVE_PID}" "${STUB_PID}"; do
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
        echo "--- serve log ---" >&2
        cat "${SERVE_LOG}" >&2 || true
        echo "--- stub log ---" >&2
        cat "${STUB_LOG}" >&2 || true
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

echo "[1/7] Setting up network namespaces (${NS_TX} <-> ${NS_RX}) and veth pair..."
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
    echo "[2/7] Attaching XDP_PASS stub on ${VETH_TX} (${NS_TX}) + XDP MLP on ${VETH_RX} (${NS_RX}) in native driver mode..."
    ip netns exec "${NS_TX}" "${BIN}" stub --iface "${VETH_TX}" --mode driver --ready-file "${STUB_READY}" >"${STUB_LOG}" 2>&1 &
    STUB_PID=$!
    for _ in $(seq 1 50); do
        [[ -e "${STUB_READY}" ]] && break
        kill -0 "${STUB_PID}" 2>/dev/null || { echo "error: stub exited prematurely" >&2; exit 1; }
        sleep 0.05
    done
    [[ -e "${STUB_READY}" ]] || { echo "error: timed out waiting for XDP stub" >&2; exit 1; }
else
    echo "[2/7] Attaching XDP MLP on ${VETH_RX} (${NS_RX}) in ${XDP_MODE} mode..."
fi

ip netns exec "${NS_RX}" "${BIN}" serve \
    --iface "${VETH_RX}" \
    --mode "${XDP_MODE}" \
    --weights "${ROOT_DIR}/testdata/weights_default.json" \
    --pin-dir "${PIN_DIR}" >"${SERVE_LOG}" 2>&1 &
SERVE_PID=$!

for _ in $(seq 1 50); do
    [[ -e "${PIN_DIR}/stats_map" ]] && break
    kill -0 "${SERVE_PID}" 2>/dev/null || { echo "error: syn4ps3 serve exited prematurely" >&2; exit 1; }
    sleep 0.1
done
[[ -e "${PIN_DIR}/stats_map" ]] || { echo "error: timed out waiting for ${PIN_DIR}/stats_map" >&2; exit 1; }

# Confirm non-UDP traffic still passes via XDP_PASS
ip netns exec "${NS_TX}" ping -c 1 -W 2 "${IP_RX}" >/dev/null

echo "[3/7] Verifying fixed-point MLP inference parity across 5 test vectors (pinned local port 45000)..."
VECTORS=(
    "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0"
    "10,20,30,40,50,60,70,80,15,25,35,45,55,65,75,85"
    "-10,25,-30,45,-50,65,-70,85,-15,20,-35,40,-55,60,-75,80"
    "127,127,127,127,127,127,127,127,-128,-128,-128,-128,-128,-128,-128,-128"
    "-128,127,-64,63,-32,31,-16,15,-8,7,-4,3,-2,1,0,-1"
)

seq_num=1
seq5_out=""
for vec in "${VECTORS[@]}"; do
    out="$(ip netns exec "${NS_TX}" "${BIN}" send \
        --addr "${IP_RX}:9999" \
        --local-port 45000 \
        --seq "${seq_num}" \
        --input "${vec}" \
        --weights "${ROOT_DIR}/testdata/weights_default.json")"
    echo "  ${out}"
    if [[ "${seq_num}" -eq 5 ]]; then
        seq5_out="$(grep -o 'out=\[[^]]*\]' <<<"${out}")"
    fi
    seq_num=$((seq_num + 1))
done

echo "[4/7] Verifying composite (ip,port) dedup, hybrid replay (seq=5), and stale drop (seq=3 < 5)..."
# Re-send seq=5 on same local port 45000 with different payload -> must replay cached seq=5 output
replay_line="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --local-port 45000 \
    --seq 5 \
    --input "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0")"
replay_out="$(grep -o 'out=\[[^]]*\]' <<<"${replay_line}")"
echo "  replay seq=5 (port 45000): ${replay_line}"
if [[ "${replay_out}" != "${seq5_out}" ]]; then
    echo "error: seq=5 replay output ${replay_out} did not match cached ${seq5_out}" >&2
    exit 1
fi

# Independent port 45001 with seq=1 must succeed (no collision with port 45000!)
other_port="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --local-port 45001 \
    --seq 1 \
    --input "${VECTORS[1]}" \
    --weights "${ROOT_DIR}/testdata/weights_default.json")"
echo "  independent port 45001 seq=1: ${other_port}"

# Stale seq=3 (< last_seq=5) on port 45000 must be dropped by XDP_DROP
if ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --local-port 45000 \
    --seq 3 \
    --retries 1 \
    --timeout 150ms \
    --input "${VECTORS[2]}" >/dev/null 2>&1; then
    echo "error: expected stale duplicate seq=3 to be dropped, but received a reply" >&2
    exit 1
fi

stats_mid="$(ip netns exec "${NS_RX}" "${BIN}" stats --pin-dir "${PIN_DIR}")"
echo "  stats after dedup checks: ${stats_mid}"
grep -q "replay_dup=1" <<<"${stats_mid}" || { echo "error: expected replay_dup=1" >&2; exit 1; }
grep -q "drop_dup=2" <<<"${stats_mid}" || { echo "error: expected drop_dup=2" >&2; exit 1; }

echo "[5/7] Verifying client retransmission recovery under 50% packet loss..."
if ip netns exec "${NS_TX}" tc qdisc add dev "${VETH_TX}" root netem loss 50% 2>/dev/null; then
    retry_out="$(ip netns exec "${NS_TX}" "${BIN}" send \
        --addr "${IP_RX}:9999" \
        --local-port 45000 \
        --seq 6 \
        --retries 20 \
        --timeout 120ms \
        --input "${VECTORS[1]}" \
        --weights "${ROOT_DIR}/testdata/weights_default.json")"
    ip netns exec "${NS_TX}" tc qdisc del dev "${VETH_TX}" root
    echo "  netem recovery seq=6: ${retry_out}"
else
    echo "  warning: tc netem unavailable; skipping netem loss injection"
fi

echo "[6/7] Verifying atomic double-buffered weight hot-swap (slot 0 -> slot 1)..."
before_out="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --local-port 45000 \
    --seq 7 \
    --input "${VECTORS[1]}" \
    --weights "${ROOT_DIR}/testdata/weights_default.json" | grep -o 'out=\[[^]]*\]')"

ip netns exec "${NS_RX}" "${BIN}" swap \
    --pin-dir "${PIN_DIR}" \
    --weights "${ROOT_DIR}/testdata/weights_alt.json"

after_line="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --local-port 45000 \
    --seq 8 \
    --input "${VECTORS[1]}" \
    --weights "${ROOT_DIR}/testdata/weights_alt.json")"
after_out="$(grep -o 'out=\[[^]]*\]' <<<"${after_line}")"
echo "  before hot-swap (slot 0): ${before_out}"
echo "  after hot-swap  (slot 1): ${after_out}"
[[ "${before_out}" != "${after_out}" ]] || { echo "error: output did not change after hot-swap" >&2; exit 1; }

echo "[7/8] Hot-swapping to trained INT8 telemetry classifier (slot 1 -> slot 0) and classifying held-out samples..."
ip netns exec "${NS_RX}" "${BIN}" swap \
    --pin-dir "${PIN_DIR}" \
    --weights "${ROOT_DIR}/testdata/weights_trained.json"

echo "[8/8] Streaming asynchronous BPF_MAP_TYPE_RINGBUF telemetry while classifying 16 samples..."
ip netns exec "${NS_RX}" "${BIN}" watch \
    --pin-dir "${PIN_DIR}" \
    --count 16 \
    --timeout 5s \
    --json >"${RB_LOG}" &
WATCH_PID=$!
sleep 0.1

ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --samples "${ROOT_DIR}/testdata/samples_trained.json" \
    --weights "${ROOT_DIR}/testdata/weights_trained.json"

wait "${WATCH_PID}"
WATCH_PID=""
rb_lines="$(wc -l < "${RB_LOG}")"
echo "  ringbuf streamed ${rb_lines} telemetry events (sample: $(head -n1 "${RB_LOG}"))"
[[ "${rb_lines}" -eq 16 ]] || { echo "error: expected 16 ringbuf events, got ${rb_lines}" >&2; exit 1; }

echo "--- final kernel stats ---"
ip netns exec "${NS_RX}" "${BIN}" stats --pin-dir "${PIN_DIR}"
echo "ALL SINGLE-NODE E2E CHECKS PASSED (mode=${XDP_MODE})"
