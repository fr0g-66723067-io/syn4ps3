#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/bench_v2_netns.sh must be run as root (e.g. sudo ./scripts/bench_v2_netns.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

NS_TX="syn-v2b-tx"
NS_RX="syn-v2b-rx"
IP4_TX="10.99.9.1"
IP4_RX="10.99.9.2"
IP6_TX="fd00:5359:4e35:9::1"
IP6_RX="fd00:5359:4e35:9::2"
COUNT="${COUNT:-3000}"
WARMUP="${WARMUP:-200}"
BPFFS_MNT="/run/syn4ps3-v2bench-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/maps"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-v2bench.XXXXXX)"
chmod 0700 "${RUN_DIR}"
STUB_READY="${RUN_DIR}/stub-ready"
KEY_FILE="${RUN_DIR}/bench.key"
SRV_PID=""
STUB_PID=""

stop_procs() {
    for pid in "${SRV_PID}" "${STUB_PID}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    SRV_PID=""
    STUB_PID=""
    rm -rf "${PIN_DIR}" "${STUB_READY}" 2>/dev/null || true
}

cleanup() {
    local rc=$?
    stop_procs
    if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
        umount "${BPFFS_MNT}" 2>/dev/null || true
    fi
    rmdir "${BPFFS_MNT}" 2>/dev/null || true
    ip netns del "${NS_TX}" 2>/dev/null || true
    ip netns del "${NS_RX}" 2>/dev/null || true
    ip link del veth-v2b-tx 2>/dev/null || true
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

"${BIN}" keygen --out "${KEY_FILE}" >/dev/null
mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

ip netns del "${NS_TX}" 2>/dev/null || true
ip netns del "${NS_RX}" 2>/dev/null || true
ip link del veth-v2b-tx 2>/dev/null || true

ip netns add "${NS_TX}"
ip netns add "${NS_RX}"
ip link add veth-v2b-tx type veth peer name veth-v2b-rx
ip link set veth-v2b-tx netns "${NS_TX}"
ip link set veth-v2b-rx netns "${NS_RX}"

ip -n "${NS_TX}" link set lo up
ip -n "${NS_RX}" link set lo up
ip -n "${NS_TX}" addr add "${IP4_TX}/24" dev veth-v2b-tx
ip -n "${NS_RX}" addr add "${IP4_RX}/24" dev veth-v2b-rx
ip -n "${NS_TX}" addr add "${IP6_TX}/64" dev veth-v2b-tx nodad
ip -n "${NS_RX}" addr add "${IP6_RX}/64" dev veth-v2b-rx nodad
ip -n "${NS_TX}" link set veth-v2b-tx up
ip -n "${NS_RX}" link set veth-v2b-rx up

ip netns exec "${NS_TX}" ping -c 1 -W 2 "${IP4_RX}" >/dev/null
ip netns exec "${NS_TX}" ping6 -c 1 -W 2 "${IP6_RX}" >/dev/null

echo "=== syn4ps3 v2 (64->32->16->8 residual GELU MLP) Benchmark (count=${COUNT}, warmup=${WARMUP}) ==="

# 1. Native XDP Driver Mode (IPv4 + IPv6, batch=1 and batch=4)
ip netns exec "${NS_TX}" "${BIN}" stub --iface veth-v2b-tx --mode driver --ready-file "${STUB_READY}" >/dev/null 2>&1 &
STUB_PID=$!
for _ in $(seq 1 50); do [[ -e "${STUB_READY}" ]] && break; sleep 0.05; done
[[ -e "${STUB_READY}" ]] || { echo "error: timed out waiting for stub" >&2; exit 1; }

ip netns exec "${NS_RX}" "${BIN}" v2-serve --iface veth-v2b-rx --mode driver \
    --model0 "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --auth-key-file "${KEY_FILE}" --pin-dir "${PIN_DIR}" >/dev/null 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do [[ -e "${PIN_DIR}/v2_stats_map" ]] && break; sleep 0.05; done
[[ -e "${PIN_DIR}/v2_stats_map" ]] || { echo "error: timed out waiting for v2-serve" >&2; exit 1; }

ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-xdp-drv-ipv4-b1" --addr "${IP4_RX}:9998" --batch-len 1 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-xdp-drv-ipv4-b4" --addr "${IP4_RX}:9998" --batch-len 4 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-xdp-drv-ipv6-b1" --addr "[${IP6_RX}]:9998" --batch-len 1 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-xdp-drv-ipv6-b4" --addr "[${IP6_RX}]:9998" --batch-len 4 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
stop_procs

# 2. Userspace Go UDP Baseline (IPv4 + IPv6, batch=1 and batch=4)
ip netns exec "${NS_RX}" "${BIN}" v2-serve-udp --listen "${IP4_RX}:9998" \
    --model0 "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --auth-key-file "${KEY_FILE}" >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.25

ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-udp-ipv4-b1" --addr "${IP4_RX}:9998" --batch-len 1 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-udp-ipv4-b4" --addr "${IP4_RX}:9998" --batch-len 4 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
stop_procs

ip netns exec "${NS_RX}" "${BIN}" v2-serve-udp --listen "[${IP6_RX}]:9998" \
    --model0 "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --auth-key-file "${KEY_FILE}" >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.25

ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-udp-ipv6-b1" --addr "[${IP6_RX}]:9998" --batch-len 1 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
ip netns exec "${NS_TX}" "${BIN}" v2-bench --label "v2-udp-ipv6-b4" --addr "[${IP6_RX}]:9998" --batch-len 4 --count "${COUNT}" --warmup "${WARMUP}" --samples "${ROOT_DIR}/testdata/v2_samples.json"
stop_procs
