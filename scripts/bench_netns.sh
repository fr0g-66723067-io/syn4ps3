#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/bench_netns.sh must be run as root (e.g. sudo ./scripts/bench_netns.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

NS_TX="syn-b-tx"
NS_RX="syn-b-rx"
IP_TX="10.99.3.1"
IP_RX="10.99.3.2"
COUNT="${COUNT:-3000}"
WARMUP="${WARMUP:-200}"
BPFFS_MNT="/run/syn4ps3-bench-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/maps"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-bench.XXXXXX)"
chmod 0700 "${RUN_DIR}"
STUB_READY="${RUN_DIR}/stub-ready"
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
    ip link del veth-b-tx 2>/dev/null || true
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

ip netns del "${NS_TX}" 2>/dev/null || true
ip netns del "${NS_RX}" 2>/dev/null || true
ip link del veth-b-tx 2>/dev/null || true

ip netns add "${NS_TX}"
ip netns add "${NS_RX}"
ip link add veth-b-tx type veth peer name veth-b-rx
ip link set veth-b-tx netns "${NS_TX}"
ip link set veth-b-rx netns "${NS_RX}"

ip -n "${NS_TX}" link set lo up
ip -n "${NS_RX}" link set lo up
ip -n "${NS_TX}" addr add "${IP_TX}/24" dev veth-b-tx
ip -n "${NS_RX}" addr add "${IP_RX}/24" dev veth-b-rx
ip -n "${NS_TX}" link set veth-b-tx up
ip -n "${NS_RX}" link set veth-b-rx up
ip netns exec "${NS_TX}" ping -c 1 -W 2 "${IP_RX}" >/dev/null

echo "=== syn4ps3 Benchmark (count=${COUNT}, warmup=${WARMUP}, verified bit-exact) ==="

# 1a. Native XDP Driver Mode (telemetry OFF vs ON)
ip netns exec "${NS_TX}" "${BIN}" stub --iface veth-b-tx --mode driver --ready-file "${STUB_READY}" >/dev/null 2>&1 &
STUB_PID=$!
for _ in $(seq 1 50); do [[ -e "${STUB_READY}" ]] && break; sleep 0.05; done
[[ -e "${STUB_READY}" ]] || { echo "error: timed out waiting for bench stub (1a)" >&2; exit 1; }

ip netns exec "${NS_RX}" "${BIN}" serve --iface veth-b-rx --mode driver --telemetry=false --weights "${ROOT_DIR}/testdata/weights_trained.json" --pin-dir "${PIN_DIR}" >/dev/null 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do [[ -e "${PIN_DIR}/stats_map" ]] && break; sleep 0.05; done
[[ -e "${PIN_DIR}/stats_map" ]] || { echo "error: timed out waiting for bench serve (1a)" >&2; exit 1; }

ip netns exec "${NS_TX}" "${BIN}" bench --label "xdp-drv-no-rb-1w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 1 --weights "${ROOT_DIR}/testdata/weights_trained.json"
ip netns exec "${NS_TX}" "${BIN}" bench --label "xdp-drv-no-rb-4w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 4 --weights "${ROOT_DIR}/testdata/weights_trained.json"
stop_procs

# 1b. Native XDP Driver Mode with async ringbuf telemetry ON
ip netns exec "${NS_TX}" "${BIN}" stub --iface veth-b-tx --mode driver --ready-file "${STUB_READY}" >/dev/null 2>&1 &
STUB_PID=$!
for _ in $(seq 1 50); do [[ -e "${STUB_READY}" ]] && break; sleep 0.05; done
[[ -e "${STUB_READY}" ]] || { echo "error: timed out waiting for bench stub (1b)" >&2; exit 1; }

ip netns exec "${NS_RX}" "${BIN}" serve --iface veth-b-rx --mode driver --telemetry=true --weights "${ROOT_DIR}/testdata/weights_trained.json" --pin-dir "${PIN_DIR}" >/dev/null 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do [[ -e "${PIN_DIR}/stats_map" ]] && break; sleep 0.05; done
[[ -e "${PIN_DIR}/stats_map" ]] || { echo "error: timed out waiting for bench serve (1b)" >&2; exit 1; }

ip netns exec "${NS_TX}" "${BIN}" bench --label "xdp-drv-rb-1w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 1 --weights "${ROOT_DIR}/testdata/weights_trained.json"
ip netns exec "${NS_TX}" "${BIN}" bench --label "xdp-drv-rb-4w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 4 --weights "${ROOT_DIR}/testdata/weights_trained.json"
stop_procs

# 2. XDP Generic Mode (telemetry OFF)
ip netns exec "${NS_RX}" "${BIN}" serve --iface veth-b-rx --mode generic --telemetry=false --weights "${ROOT_DIR}/testdata/weights_trained.json" --pin-dir "${PIN_DIR}" >/dev/null 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do [[ -e "${PIN_DIR}/stats_map" ]] && break; sleep 0.05; done
[[ -e "${PIN_DIR}/stats_map" ]] || { echo "error: timed out waiting for bench serve (generic)" >&2; exit 1; }

ip netns exec "${NS_TX}" "${BIN}" bench --label "xdp-gen-no-rb-1w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 1 --weights "${ROOT_DIR}/testdata/weights_trained.json"
ip netns exec "${NS_TX}" "${BIN}" bench --label "xdp-gen-no-rb-4w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 4 --weights "${ROOT_DIR}/testdata/weights_trained.json"
stop_procs

# 3. Userspace Go UDP Baseline
ip netns exec "${NS_RX}" "${BIN}" serve-udp --listen "${IP_RX}:9999" --weights "${ROOT_DIR}/testdata/weights_trained.json" >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.2

ip netns exec "${NS_TX}" "${BIN}" bench --label "userspace-1w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 1 --weights "${ROOT_DIR}/testdata/weights_trained.json"
ip netns exec "${NS_TX}" "${BIN}" bench --label "userspace-4w" --addr "${IP_RX}:9999" --count "${COUNT}" --warmup "${WARMUP}" --workers 4 --weights "${ROOT_DIR}/testdata/weights_trained.json"
stop_procs
