#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_offload.sh must be run as root (e.g. sudo ./scripts/test_offload.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

DEV_ID=99
RUN_DIR="$(mktemp -d /tmp/syn4ps3-offload.XXXXXX)"
chmod 0700 "${RUN_DIR}"
SERVE_LOG="${RUN_DIR}/offload.log"
BPFFS_MNT="/run/syn4ps3-offload-bpffs-$$"
PIN_DIR="${BPFFS_MNT}/offload"
SERVE_PID=""
CREATED_NSIM=0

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
    if [[ "${CREATED_NSIM}" -eq 1 && -w /sys/bus/netdevsim/del_device ]]; then
        echo "${DEV_ID}" > /sys/bus/netdevsim/del_device 2>/dev/null || true
    fi
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- offload serve log ---" >&2
        cat "${SERVE_LOG}" >&2 || true
    fi
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

echo "[1/4] Probing physical/host NICs for SmartNIC XDP hardware offload..."
"${BIN}" probe

echo "[2/4] Loading Linux netdevsim SmartNIC simulator..."
modprobe netdevsim
# Pick an unused dev_id starting at 99 to avoid clobbering any pre-existing netdevsim device.
while [[ -d "/sys/bus/netdevsim/devices/netdevsim${DEV_ID}" ]]; do
    DEV_ID=$((DEV_ID + 1))
done
echo "${DEV_ID} 1" > /sys/bus/netdevsim/new_device
CREATED_NSIM=1
udevadm settle --timeout=3 2>/dev/null || sleep 0.2

NSIM_IF=""
for _ in $(seq 1 30); do
    NSIM_IF="$(ls "/sys/bus/netdevsim/devices/netdevsim${DEV_ID}/net" 2>/dev/null | head -n1 || true)"
    [[ -n "${NSIM_IF}" ]] && break
    sleep 0.05
done
[[ -n "${NSIM_IF}" ]] || { echo "error: netdevsim interface did not appear" >&2; exit 1; }
ip link set "${NSIM_IF}" up
echo "  created simulated SmartNIC interface: ${NSIM_IF}"

echo "[3/4] Probing ${NSIM_IF} (expecting offload_mlp=true, host_prog_offload=false)..."
probe_out="$("${BIN}" probe --iface "${NSIM_IF}")"
echo "  ${probe_out}"
if ! grep -q "offload_mlp=true" <<<"${probe_out}"; then
    echo "error: expected offload_mlp=true on netdevsim ${NSIM_IF}" >&2
    exit 1
fi

echo "[4/4] Attaching xdp_nn_offload_prog to ${NSIM_IF} in true XDP_FLAGS_HW_MODE (xdpoffload)..."
mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

"${BIN}" serve \
    --iface "${NSIM_IF}" \
    --mode offload \
    --weights "${ROOT_DIR}/testdata/weights_trained.json" \
    --pin-dir "${PIN_DIR}" >"${SERVE_LOG}" 2>&1 &
SERVE_PID=$!

for _ in $(seq 1 50); do
    [[ -e "${PIN_DIR}/offload_model_map" ]] && break
    kill -0 "${SERVE_PID}" 2>/dev/null || { echo "error: offload serve exited prematurely" >&2; exit 1; }
    sleep 0.05
done
[[ -e "${PIN_DIR}/offload_model_map" ]] || { echo "error: timed out waiting for offload_model_map" >&2; exit 1; }

link_state="$(ip -d link show dev "${NSIM_IF}")"
echo "${link_state}" | grep -E "prog/xdp|xdpoffload|${NSIM_IF}"
if ! grep -q "xdpoffload" <<<"${link_state}"; then
    echo "error: expected 'xdpoffload' attached on ${NSIM_IF}" >&2
    exit 1
fi

echo "ALL SMARTNIC HARDWARE OFFLOAD CHECKS PASSED (${NSIM_IF} xdpoffload)"
