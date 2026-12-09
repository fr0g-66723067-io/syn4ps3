#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_chain.sh must be run as root (e.g. sudo ./scripts/test_chain.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

NS_CLI="syn-c-cli"
NS_A="syn-c-a"
NS_B="syn-c-b"
BPFFS_MNT="/run/syn4ps3-chain-bpffs-$$"
PIN_A="${BPFFS_MNT}/node_a"
PIN_B="${BPFFS_MNT}/node_b"
XDP_MODE="${XDP_MODE:-driver}"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-chain.XXXXXX)"
chmod 0700 "${RUN_DIR}"
LOG_A="${RUN_DIR}/node-a.log"
LOG_B="${RUN_DIR}/node-b.log"
LOG_STUB="${RUN_DIR}/stub.log"
STUB_READY="${RUN_DIR}/stub-ready"
PID_A=""
PID_B=""
PID_STUB=""

cleanup() {
    local rc=$?
    for pid in "${PID_A}" "${PID_B}" "${PID_STUB}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${PIN_A}" "${PIN_B}" 2>/dev/null || true
    if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
        umount "${BPFFS_MNT}" 2>/dev/null || true
    fi
    rmdir "${BPFFS_MNT}" 2>/dev/null || true
    ip netns del "${NS_CLI}" 2>/dev/null || true
    ip netns del "${NS_A}" 2>/dev/null || true
    ip netns del "${NS_B}" 2>/dev/null || true
    ip link del veth-cli 2>/dev/null || true
    ip link del veth-a-out 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- node A log ---" >&2; cat "${LOG_A}" >&2 || true
        echo "--- node B log ---" >&2; cat "${LOG_B}" >&2 || true
        echo "--- stub log ---" >&2; cat "${LOG_STUB}" >&2 || true
    fi
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

ip netns del "${NS_CLI}" 2>/dev/null || true
ip netns del "${NS_A}" 2>/dev/null || true
ip netns del "${NS_B}" 2>/dev/null || true
ip link del veth-cli 2>/dev/null || true
ip link del veth-a-out 2>/dev/null || true

echo "[1/5] Building 3-namespace chained topology: ${NS_CLI} <-> ${NS_A} (Layer 1) <-> ${NS_B} (Layer 2)..."
ip netns add "${NS_CLI}"
ip netns add "${NS_A}"
ip netns add "${NS_B}"

ip link add veth-cli type veth peer name veth-a-in
ip link add veth-a-out type veth peer name veth-b

ip link set veth-cli netns "${NS_CLI}"
ip link set veth-a-in netns "${NS_A}"
ip link set veth-a-out netns "${NS_A}"
ip link set veth-b netns "${NS_B}"

ip -n "${NS_CLI}" link set lo up
ip -n "${NS_A}" link set lo up
ip -n "${NS_B}" link set lo up

ip -n "${NS_CLI}" addr add 10.99.1.1/24 dev veth-cli
ip -n "${NS_A}" addr add 10.99.1.2/24 dev veth-a-in
ip -n "${NS_A}" addr add 10.99.2.1/24 dev veth-a-out
ip -n "${NS_B}" addr add 10.99.2.2/24 dev veth-b

ip -n "${NS_CLI}" link set veth-cli up
ip -n "${NS_A}" link set veth-a-in up
ip -n "${NS_A}" link set veth-a-out up
ip -n "${NS_B}" link set veth-b up

MAC_CLI="$(ip -n "${NS_CLI}" -o link show veth-cli | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}')"
MAC_B="$(ip -n "${NS_B}" -o link show veth-b | awk '{for(i=1;i<=NF;i++) if($i=="link/ether") print $(i+1)}')"

# Populate ARP on client <-> Node A segment
ip netns exec "${NS_CLI}" ping -c 1 -W 2 10.99.1.2 >/dev/null

if [[ "${XDP_MODE}" == "driver" ]]; then
    ip netns exec "${NS_CLI}" "${BIN}" stub --iface veth-cli --mode driver --ready-file "${STUB_READY}" >"${LOG_STUB}" 2>&1 &
    PID_STUB=$!
    for _ in $(seq 1 50); do
        [[ -e "${STUB_READY}" ]] && break
        kill -0 "${PID_STUB}" 2>/dev/null || { echo "error: stub exited prematurely" >&2; exit 1; }
        sleep 0.05
    done
    [[ -e "${STUB_READY}" ]] || { echo "error: timed out waiting for chain stub" >&2; exit 1; }
fi

echo "[2/5] Attaching Stage-2 XDP (Layer 2 + XDP_TX) on ${NS_B} and Stage-1 XDP (Layer 1 + bpf_redirect) on ${NS_A} (mode=${XDP_MODE})..."
ip netns exec "${NS_B}" "${BIN}" serve-stage2 \
    --iface veth-b \
    --mode "${XDP_MODE}" \
    --weights "${ROOT_DIR}/testdata/weights_trained.json" \
    --pin-dir "${PIN_B}" >"${LOG_B}" 2>&1 &
PID_B=$!

ip netns exec "${NS_A}" "${BIN}" serve-stage1 \
    --in-iface veth-a-in \
    --out-iface veth-a-out \
    --mode "${XDP_MODE}" \
    --weights "${ROOT_DIR}/testdata/weights_trained.json" \
    --pin-dir "${PIN_A}" \
    --local-in-ip 10.99.1.2 \
    --local-out-ip 10.99.2.1 \
    --next-ip 10.99.2.2 \
    --next-mac "${MAC_B}" \
    --client-mac "${MAC_CLI}" >"${LOG_A}" 2>&1 &
PID_A=$!

for _ in $(seq 1 50); do
    [[ -e "${PIN_A}/stats_map" && -e "${PIN_B}/stats_map" ]] && break
    sleep 0.1
done
[[ -e "${PIN_A}/stats_map" && -e "${PIN_B}/stats_map" ]] || { echo "error: timed out waiting for chain maps" >&2; exit 1; }

echo "[3/5] Running 16 labeled telemetry samples through 2-node XDP pipeline (Node A L1 -> Node B L2 -> Client)..."
ip netns exec "${NS_CLI}" "${BIN}" send \
    --addr 10.99.1.2:9999 \
    --samples "${ROOT_DIR}/testdata/samples_trained.json" \
    --weights "${ROOT_DIR}/testdata/weights_trained.json"

echo "[4/5] Verifying coordinated atomic hot-swap across both nodes (weights_trained -> weights_alt)..."
VEC="10,20,30,40,50,60,70,80,15,25,35,45,55,65,75,85"
before_out="$(ip netns exec "${NS_CLI}" "${BIN}" send \
    --addr 10.99.1.2:9999 \
    --local-port 46000 \
    --seq 1 \
    --input "${VEC}" \
    --weights "${ROOT_DIR}/testdata/weights_trained.json" | grep -o 'out=\[[^]]*\]')"

ip netns exec "${NS_A}" "${BIN}" swap --pin-dir "${PIN_A}" --weights "${ROOT_DIR}/testdata/weights_alt.json"
ip netns exec "${NS_B}" "${BIN}" swap --pin-dir "${PIN_B}" --weights "${ROOT_DIR}/testdata/weights_alt.json"

after_line="$(ip netns exec "${NS_CLI}" "${BIN}" send \
    --addr 10.99.1.2:9999 \
    --local-port 46000 \
    --seq 2 \
    --input "${VEC}" \
    --weights "${ROOT_DIR}/testdata/weights_alt.json")"
after_out="$(grep -o 'out=\[[^]]*\]' <<<"${after_line}")"
echo "  chained before swap: ${before_out}"
echo "  chained after swap:  ${after_out}"
[[ "${before_out}" != "${after_out}" ]] || { echo "error: chained output did not change after swap" >&2; exit 1; }

echo "[5/5] Verifying per-node XDP counters (zero kernel/userspace traversal on Node A & Node B)..."
stats_a="$(ip netns exec "${NS_A}" "${BIN}" stats --pin-dir "${PIN_A}")"
stats_b="$(ip netns exec "${NS_B}" "${BIN}" stats --pin-dir "${PIN_B}")"
echo "  Node A (Layer 1 + redirect): ${stats_a}"
echo "  Node B (Layer 2 + XDP_TX):   ${stats_b}"
grep -q "chain_fwd=18" <<<"${stats_a}" || { echo "error: expected chain_fwd=18 on Node A" >&2; exit 1; }
grep -q "tx_ok=18" <<<"${stats_a}" || { echo "error: expected tx_ok=18 on Node A" >&2; exit 1; }
grep -q "rx_valid=18" <<<"${stats_b}" || { echo "error: expected rx_valid=18 on Node B" >&2; exit 1; }
grep -q "tx_ok=18" <<<"${stats_b}" || { echo "error: expected tx_ok=18 on Node B" >&2; exit 1; }
grep -q "err_map=0" <<<"${stats_a}" && grep -q "err_map=0" <<<"${stats_b}"

echo "ALL CHAINED TWO-NODE XDP CHECKS PASSED (mode=${XDP_MODE})"
