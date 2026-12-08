#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_netns.sh must be run as root (e.g. sudo ./scripts/test_netns.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
NS_TX="syn-tx"
NS_RX="syn-rx"
VETH_TX="veth-tx"
VETH_RX="veth-rx"
IP_TX="10.99.0.1"
IP_RX="10.99.0.2"
BPFFS_MNT="/run/syn4ps3-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/maps"
XDP_MODE="${XDP_MODE:-generic}"
SERVE_LOG="$(mktemp /tmp/syn4ps3-serve.XXXXXX.log)"
SERVE_PID=""

if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

cleanup() {
    local rc=$?
    if [[ -n "${SERVE_PID}" ]] && kill -0 "${SERVE_PID}" 2>/dev/null; then
        kill -TERM "${SERVE_PID}" 2>/dev/null || true
        wait "${SERVE_PID}" 2>/dev/null || true
    fi
    rm -rf "${PIN_DIR}" 2>/dev/null || true
    if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
        umount "${BPFFS_MNT}" 2>/dev/null || true
    fi
    rmdir "${BPFFS_MNT}" 2>/dev/null || true
    ip netns del "${NS_TX}" 2>/dev/null || true
    ip netns del "${NS_RX}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- serve log (${SERVE_LOG}) ---" >&2
        cat "${SERVE_LOG}" >&2 || true
    fi
    rm -f "${SERVE_LOG}"
    exit "${rc}"
}
trap cleanup EXIT

# Mount a dedicated bpffs under /run so ip netns exec (which remounts /sys) shares pinned maps
mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

# Clean any leftover namespaces from prior aborted runs
ip netns del "${NS_TX}" 2>/dev/null || true
ip netns del "${NS_RX}" 2>/dev/null || true

echo "[1/6] Setting up network namespaces (${NS_TX} <-> ${NS_RX}) and veth pair..."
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

# Verify baseline IPv4 connectivity
ip netns exec "${NS_TX}" ping -c 1 -W 2 "${IP_RX}" >/dev/null

echo "[2/6] Attaching XDP MLP program in ${NS_RX} (iface=${VETH_RX}, mode=${XDP_MODE})..."
ip netns exec "${NS_RX}" "${BIN}" serve \
    --iface "${VETH_RX}" \
    --mode "${XDP_MODE}" \
    --weights "${ROOT_DIR}/testdata/weights_default.json" \
    --pin-dir "${PIN_DIR}" >"${SERVE_LOG}" 2>&1 &
SERVE_PID=$!

for _ in $(seq 1 50); do
    if [[ -e "${PIN_DIR}/stats_map" ]]; then
        break
    fi
    if ! kill -0 "${SERVE_PID}" 2>/dev/null; then
        echo "error: syn4ps3 serve exited prematurely" >&2
        exit 1
    fi
    sleep 0.1
done
if [[ ! -e "${PIN_DIR}/stats_map" ]]; then
    echo "error: timed out waiting for pinned BPF maps at ${PIN_DIR}" >&2
    exit 1
fi

# Confirm non-UDP traffic still passes via XDP_PASS
ip netns exec "${NS_TX}" ping -c 1 -W 2 "${IP_RX}" >/dev/null

echo "[3/6] Verifying fixed-point MLP inference parity across 5 test vectors..."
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
        --seq "${seq_num}" \
        --input "${vec}" \
        --weights "${ROOT_DIR}/testdata/weights_default.json")"
    echo "  ${out}"
    if [[ "${seq_num}" -eq 5 ]]; then
        seq5_out="$(grep -o 'out=\[[^]]*\]' <<<"${out}")"
    fi
    seq_num=$((seq_num + 1))
done

echo "[4/6] Verifying hybrid replay (seq=5 repeat) and stale duplicate drop (seq=3 < 5)..."
# Re-send seq=5 with a completely different payload; XDP must replay cached seq=5 output without recomputing
replay_line="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --seq 5 \
    --input "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0")"
replay_out="$(grep -o 'out=\[[^]]*\]' <<<"${replay_line}")"
echo "  replay seq=5: ${replay_line}"
if [[ "${replay_out}" != "${seq5_out}" ]]; then
    echo "error: seq=5 replay output ${replay_out} did not match cached ${seq5_out}" >&2
    exit 1
fi

# Stale seq=3 (< last_seq=5) must be dropped by XDP_DROP and exhaust retries
if ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --seq 3 \
    --retries 1 \
    --timeout 150ms \
    --input "${VECTORS[2]}" >/dev/null 2>&1; then
    echo "error: expected stale duplicate seq=3 to be dropped, but received a reply" >&2
    exit 1
fi

stats_mid="$(ip netns exec "${NS_RX}" "${BIN}" stats --pin-dir "${PIN_DIR}")"
echo "  stats after dedup checks: ${stats_mid}"
if ! grep -q "replay_dup=1" <<<"${stats_mid}"; then
    echo "error: expected replay_dup=1 in stats: ${stats_mid}" >&2
    exit 1
fi
if ! grep -q "drop_dup=2" <<<"${stats_mid}"; then
    echo "error: expected drop_dup=2 in stats: ${stats_mid}" >&2
    exit 1
fi

echo "[5/6] Verifying client retransmission recovery under packet loss..."
if ip netns exec "${NS_TX}" tc qdisc add dev "${VETH_TX}" root netem loss 50% 2>/dev/null; then
    retry_out="$(ip netns exec "${NS_TX}" "${BIN}" send \
        --addr "${IP_RX}:9999" \
        --seq 6 \
        --retries 20 \
        --timeout 120ms \
        --input "${VECTORS[1]}" \
        --weights "${ROOT_DIR}/testdata/weights_default.json")"
    ip netns exec "${NS_TX}" tc qdisc del dev "${VETH_TX}" root
    echo "  netem recovery seq=6: ${retry_out}"
else
    echo "  warning: tc netem unavailable in kernel; skipping netem loss injection"
fi

echo "[6/6] Verifying live BPF_MAP_TYPE_ARRAY weight hot-swap without detaching XDP..."
before_out="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --seq 7 \
    --input "${VECTORS[1]}" \
    --weights "${ROOT_DIR}/testdata/weights_default.json" | grep -o 'out=\[[^]]*\]')"

ip netns exec "${NS_RX}" "${BIN}" swap \
    --pin-dir "${PIN_DIR}" \
    --weights "${ROOT_DIR}/testdata/weights_alt.json"

after_line="$(ip netns exec "${NS_TX}" "${BIN}" send \
    --addr "${IP_RX}:9999" \
    --seq 8 \
    --input "${VECTORS[1]}" \
    --weights "${ROOT_DIR}/testdata/weights_alt.json")"
after_out="$(grep -o 'out=\[[^]]*\]' <<<"${after_line}")"
echo "  before hot-swap: ${before_out}"
echo "  after hot-swap:  ${after_out}"

if [[ "${before_out}" == "${after_out}" ]]; then
    echo "error: output did not change after hot-swapping weights" >&2
    exit 1
fi

echo "--- final kernel stats ---"
ip netns exec "${NS_RX}" "${BIN}" stats --pin-dir "${PIN_DIR}"
echo "ALL E2E CHECKS PASSED"
