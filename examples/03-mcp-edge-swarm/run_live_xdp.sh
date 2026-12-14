#!/usr/bin/env bash
# Privileged Linux end-to-end runner for examples/03-mcp-edge-swarm --live-swarm.
# Spins up 2 native XDPDriverMode swarm-node instances in isolated network namespaces,
# drives all 6 live MCP tools (plugin load/exec/telemetry, zero-copy XDP forward, KV, blob sync)
# through examples/03-mcp-edge-swarm, and scrapes Prometheus /metrics from Node 1.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run with sudo (e.g. sudo ./examples/03-mcp-edge-swarm/run_live_xdp.sh)" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
  echo "error: ${BIN} not found; run 'make build' first" >&2
  exit 1
fi

BR="br-ex03-sw"
NS_COORD="ex03-coord"
NS_N1="ex03-n1"
NS_N2="ex03-n2"
IP_COORD="10.99.15.1"
IP_N1="10.99.15.2"
IP_N2="10.99.15.3"
XDP_MODE="${XDP_MODE:-driver}"
BPFFS_MNT="/run/syn4ps3-ex03-bpffs-$$"
PIN_N1="${BPFFS_MNT}/n1"
PIN_N2="${BPFFS_MNT}/n2"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-ex03-live.XXXXXX)"
chmod 0700 "${RUN_DIR}"
KEY_FILE="${RUN_DIR}/swarm.key"
EX03_BIN="${RUN_DIR}/ex03-client"
PID_N1="" PID_N2="" PID_STUB1="" PID_STUB2=""

cleanup() {
  local rc=$?
  for pid in "${PID_N1}" "${PID_N2}" "${PID_STUB1}" "${PID_STUB2}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  rm -rf "${PIN_N1}" "${PIN_N2}" 2>/dev/null || true
  if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
    umount "${BPFFS_MNT}" 2>/dev/null || true
  fi
  rmdir "${BPFFS_MNT}" 2>/dev/null || true
  for ns in "${NS_COORD}" "${NS_N1}" "${NS_N2}"; do
    ip netns del "${ns}" 2>/dev/null || true
  done
  ip link del "${BR}" 2>/dev/null || true
  for lk in brp-ex03-c brp-ex03-n1 brp-ex03-n2; do
    ip link del "${lk}" 2>/dev/null || true
  done
  if [[ "${rc}" -ne 0 ]]; then
    echo "--- n1 log ---" >&2; cat "${RUN_DIR}/n1.log" >&2 || true
    echo "--- n2 log ---" >&2; cat "${RUN_DIR}/n2.log" >&2 || true
  fi
  rm -rf "${RUN_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

(cd "${ROOT_DIR}" && CGO_ENABLED=0 go build -o "${EX03_BIN}" ./examples/03-mcp-edge-swarm)
"${BIN}" keygen --out "${KEY_FILE}"

mkdir -p "${BPFFS_MNT}" "${RUN_DIR}/sb1" "${RUN_DIR}/sb2"
mount -t bpf bpffs "${BPFFS_MNT}"

ip link add "${BR}" type bridge
ip link set "${BR}" up

setup_peer() {
  local ns="$1" veth="$2" brport="$3" ipaddr="$4"
  ip netns del "${ns}" 2>/dev/null || true
  ip netns add "${ns}"
  ip link add "${veth}" type veth peer name "${brport}"
  ip link set "${veth}" netns "${ns}"
  ip link set "${brport}" master "${BR}"
  ip link set "${brport}" up
  ip -n "${ns}" link set lo up
  ip -n "${ns}" addr add "${ipaddr}/24" dev "${veth}"
  ip -n "${ns}" link set "${veth}" up
}

setup_peer "${NS_COORD}" "veth-ex03-c"  "brp-ex03-c"  "${IP_COORD}"
setup_peer "${NS_N1}"    "veth-ex03-n1" "brp-ex03-n1" "${IP_N1}"
setup_peer "${NS_N2}"    "veth-ex03-n2" "brp-ex03-n2" "${IP_N2}"

if [[ "${XDP_MODE}" == "driver" ]]; then
  "${BIN}" stub --iface brp-ex03-n1 --mode driver --ready-file "${RUN_DIR}/r1" >/dev/null 2>&1 &
  PID_STUB1=$!
  "${BIN}" stub --iface brp-ex03-n2 --mode driver --ready-file "${RUN_DIR}/r2" >/dev/null 2>&1 &
  PID_STUB2=$!
  for _ in $(seq 1 40); do
    [[ -e "${RUN_DIR}/r1" && -e "${RUN_DIR}/r2" ]] && break
    sleep 0.05
  done
fi

ip netns exec "${NS_COORD}" ping -c 1 -W 2 "${IP_N1}" >/dev/null
ip netns exec "${NS_COORD}" ping -c 1 -W 2 "${IP_N2}" >/dev/null
ip netns exec "${NS_N1}" ping -c 1 -W 2 "${IP_N2}" >/dev/null

ip netns exec "${NS_N1}" "${BIN}" swarm-node \
  --id n1 --iface veth-ex03-n1 --mode "${XDP_MODE}" \
  --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
  --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
  --root "${RUN_DIR}/sb1" \
  --auth-key-file "${KEY_FILE}" \
  --sync-listen "${IP_N1}:9997" \
  --peers "n2=${IP_N2}:9997" \
  --fwd-peers "0=${IP_N2}:9998" \
  --metrics-listen "${IP_N1}:9109" \
  --pin-dir "${PIN_N1}" >"${RUN_DIR}/n1.log" 2>&1 &
PID_N1=$!

ip netns exec "${NS_N2}" "${BIN}" swarm-node \
  --id n2 --iface veth-ex03-n2 --mode "${XDP_MODE}" \
  --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
  --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
  --root "${RUN_DIR}/sb2" \
  --auth-key-file "${KEY_FILE}" \
  --sync-listen "${IP_N2}:9997" \
  --peers "n1=${IP_N1}:9997" \
  --fwd-peers "0=${IP_N1}:9998" \
  --pin-dir "${PIN_N2}" >"${RUN_DIR}/n2.log" 2>&1 &
PID_N2=$!

for _ in $(seq 1 60); do
  [[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] && break
  sleep 0.05
done
[[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] || { echo "error: swarm nodes did not start" >&2; exit 1; }

echo "[ex03-live] Driving 2 native ${XDP_MODE}-mode XDP swarm-nodes via examples/03-mcp-edge-swarm --live-swarm..."
ip netns exec "${NS_COORD}" "${EX03_BIN}" \
  --bin "${BIN}" \
  --nodes "n1=${IP_N1}:9998,n2=${IP_N2}:9998" \
  --auth-key-file "${KEY_FILE}" \
  --allow-mutations \
  --live-swarm

echo "[ex03-live] Scraping Prometheus /metrics from Node 1 (${IP_N1}:9109)..."
ip netns exec "${NS_COORD}" curl -fsS "http://${IP_N1}:9109/metrics" \
  | grep -E '^syn4ps3_v2_(rx_valid|xdp_forward|plugin_calls)_total|^syn4ps3_v2_plugin_hits_total.*slot="0"'
echo "[ex03-live] LIVE 2-NODE XDP MCP SWARM + METRICS VERIFIED"
