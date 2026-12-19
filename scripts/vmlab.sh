#!/usr/bin/env bash
# Manage a local 2-VM (source + target) QEMU/KVM lab for XDP traffic capture,
# training data generation, and inline defense testing.
#
# Topology:
#   - Management NIC (ens3): QEMU user-mode NAT with localhost SSH forwarding
#       source: 127.0.0.1:${VM_SOURCE_SSH_PORT} (default 2221)
#       target: 127.0.0.1:${VM_TARGET_SSH_PORT} (default 2222)
#   - Isolated data-plane NIC (eth-lab): QEMU point-to-point L2 socket
#       source: ${VM_SOURCE_IP}/24 (default 10.99.42.10/24, MAC 52:54:00:42:01:10)
#       target: ${VM_TARGET_IP}/24 (default 10.99.42.20/24, MAC 52:54:00:42:01:20)
#     virtio-net-pci has GSO/TSO/UFO/mrg_rxbuf disabled so native XDP attaches
#     cleanly and packets are not coalesced before capture.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU_X86_64:-qemu-system-x86_64}"
VM_DIR="${VM_DIR:-${ROOT_DIR}/.vmlab}"
VM_CACHE_DIR="${VM_CACHE_DIR:-/tmp/syn4ps3-vm-cache}"
VM_IMAGE_URL="${VM_IMAGE_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"
VM_BASE_IMAGE="${VM_BASE_IMAGE:-${VM_CACHE_DIR}/noble-server-cloudimg-amd64.img}"
VM_MEM_MB="${VM_MEM_MB:-4096}"
VM_CPUS="${VM_CPUS:-2}"
VM_DISK_SIZE="${VM_DISK_SIZE:-40G}"
VM_USER="${VM_USER:-lab}"
VM_SOURCE_SSH_PORT="${VM_SOURCE_SSH_PORT:-2221}"
VM_TARGET_SSH_PORT="${VM_TARGET_SSH_PORT:-2222}"
VM_LINK_PORT="${VM_LINK_PORT:-19420}"
VM_SOURCE_IP="${VM_SOURCE_IP:-10.99.42.10}"
VM_TARGET_IP="${VM_TARGET_IP:-10.99.42.20}"
VM_SSH_TIMEOUT="${VM_SSH_TIMEOUT:-180}"
SYN4PS3_BIN="${SYN4PS3_BIN:-${ROOT_DIR}/bin/syn4ps3}"

SOURCE_MGMT_MAC="52:54:00:42:00:11"
TARGET_MGMT_MAC="52:54:00:42:00:21"
SOURCE_DATA_MAC="52:54:00:42:01:10"
TARGET_DATA_MAC="52:54:00:42:01:20"

KEY_PATH="${VM_DIR}/id_ed25519"
NET_MODE_FILE="${VM_DIR}/net-mode"

SSH_OPTS=(
  -i "${KEY_PATH}"
  -o BatchMode=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=3
  -o LogLevel=ERROR
)

die() {
  echo "error: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "$1 not found in PATH"
}

is_running() {
  local name="$1"
  local pidfile="${VM_DIR}/${name}.pid"
  if [[ -f "${pidfile}" ]]; then
    local pid
    pid="$(cat "${pidfile}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

current_net_mode() {
  if [[ "${VM_ISOLATED:-0}" == "1" ]]; then
    echo "isolated"
    return 0
  fi
  if [[ -f "${NET_MODE_FILE}" ]] && [[ "$(cat "${NET_MODE_FILE}" 2>/dev/null || true)" == "isolated" ]]; then
    echo "isolated"
    return 0
  fi
  echo "exposed"
}

live_net_mode() {
  local pid="$1"
  if [[ -r "/proc/${pid}/cmdline" ]] && tr '\0' ' ' < "/proc/${pid}/cmdline" | grep -q "restrict=on"; then
    echo "isolated"
  else
    echo "exposed"
  fi
}

ensure_base_image() {
  if [[ -s "${VM_BASE_IMAGE}" ]]; then
    return 0
  fi
  need_cmd curl
  mkdir -p "$(dirname "${VM_BASE_IMAGE}")"

  local tmp="${VM_BASE_IMAGE}.tmp"
  if [[ -s "${tmp}" ]]; then
    local have remote_len
    have="$(stat -c %s "${tmp}" 2>/dev/null || wc -c < "${tmp}")"
    remote_len="$(curl -fsIL --connect-timeout 10 "${VM_IMAGE_URL}" 2>/dev/null \
      | awk 'tolower($1)=="content-length:" {gsub("\r","",$2); len=$2} END {print len}')"
    if [[ "${remote_len}" =~ ^[0-9]+$ ]] && (( have > remote_len )); then
      echo "[vmlab] Existing partial file (${have} B) is larger than remote (${remote_len} B); restarting download..."
      rm -f "${tmp}"
    fi
  fi

  if [[ -s "${tmp}" ]]; then
    local have
    have="$(stat -c %s "${tmp}" 2>/dev/null || wc -c < "${tmp}")"
    echo "[vmlab] Resuming base cloud image download (${have} bytes already fetched) -> ${VM_BASE_IMAGE}"
  else
    echo "[vmlab] Downloading base cloud image -> ${VM_BASE_IMAGE}"
    echo "[vmlab]   url: ${VM_IMAGE_URL}"
    echo "[vmlab]   tip: set VM_BASE_IMAGE=/path/to/local.img to skip download"
  fi

  local curl_args=(
    -fL
    --progress-bar
    -C -
    --connect-timeout 20
    --speed-limit 1024
    --speed-time 30
    --retry 5
    --retry-delay 3
    --retry-all-errors
    -o "${tmp}"
    "${VM_IMAGE_URL}"
  )

  local rc=0
  curl "${curl_args[@]}" || rc=$?
  if [[ "${rc}" -eq 33 ]]; then
    # HTTP range error (server rejected resume or stale .tmp larger than remote): restart cleanly.
    echo "[vmlab] Resume range rejected (curl exit 33); restarting download from byte 0..." >&2
    rm -f "${tmp}"
    rc=0
    curl "${curl_args[@]}" || rc=$?
  fi
  if [[ "${rc}" -ne 0 ]]; then
    die "download failed (curl exit ${rc}); partial file kept at ${tmp} — re-run 'make vm-up' to resume"
  fi

  mv "${tmp}" "${VM_BASE_IMAGE}"
}

ensure_ssh_key() {
  mkdir -p "${VM_DIR}"
  if [[ ! -f "${KEY_PATH}" ]]; then
    need_cmd ssh-keygen
    ssh-keygen -t ed25519 -N "" -C "syn4ps3-vmlab" -f "${KEY_PATH}" >/dev/null
    chmod 600 "${KEY_PATH}"
  fi
}

make_seed_iso() {
  local name="$1"
  local mgmt_mac="$2"
  local data_mac="$3"
  local data_ip="$4"
  local seed_dir="${VM_DIR}/seed-${name}"
  local seed_iso="${VM_DIR}/${name}-seed.iso"
  local pubkey
  pubkey="$(cat "${KEY_PATH}.pub")"

  rm -rf "${seed_dir}"
  mkdir -p "${seed_dir}"

  cat > "${seed_dir}/meta-data" <<EOF
instance-id: syn4ps3-${name}
local-hostname: syn4ps3-${name}
EOF

  cat > "${seed_dir}/user-data" <<EOF
#cloud-config
hostname: syn4ps3-${name}
manage_etc_hosts: true
users:
  - name: ${VM_USER}
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - ${pubkey}
ssh_pwauth: false
runcmd:
  - [sh, -c, "ethtool -K eth-lab gro off lro off tso off gso off 2>/dev/null || true"]
EOF

  cat > "${seed_dir}/network-config" <<EOF
version: 2
ethernets:
  mgmt:
    match:
      macaddress: "${mgmt_mac}"
    set-name: eth-mgmt
    dhcp4: true
  lab:
    match:
      macaddress: "${data_mac}"
    set-name: eth-lab
    dhcp4: false
    addresses:
      - ${data_ip}/24
EOF

  if command -v genisoimage >/dev/null 2>&1; then
    genisoimage -quiet -output "${seed_iso}" -volid cidata -joliet -rock \
      "${seed_dir}/user-data" "${seed_dir}/meta-data" "${seed_dir}/network-config"
  elif command -v mkisofs >/dev/null 2>&1; then
    mkisofs -quiet -output "${seed_iso}" -volid cidata -joliet -rock \
      "${seed_dir}/user-data" "${seed_dir}/meta-data" "${seed_dir}/network-config"
  elif command -v xorriso >/dev/null 2>&1; then
    xorriso -as mkisofs -quiet -output "${seed_iso}" -volid cidata -joliet -rock \
      "${seed_dir}/user-data" "${seed_dir}/meta-data" "${seed_dir}/network-config"
  else
    die "need genisoimage, mkisofs, or xorriso to build cloud-init seed ISO"
  fi
}

ensure_overlay() {
  local name="$1"
  local overlay="${VM_DIR}/${name}.qcow2"
  if [[ ! -f "${overlay}" ]]; then
    need_cmd qemu-img
    qemu-img create -q -f qcow2 -F qcow2 -b "${VM_BASE_IMAGE}" "${overlay}" "${VM_DISK_SIZE}"
  fi
}

wait_for_link_listen() {
  local i
  for i in $(seq 1 50); do
    if ss -lnt "sport = :${VM_LINK_PORT}" 2>/dev/null | grep -q LISTEN; then
      return 0
    fi
    sleep 0.2
  done
  die "target data-plane socket 127.0.0.1:${VM_LINK_PORT} did not start listening"
}

launch_vm() {
  local name="$1"
  local ssh_port="$2"
  local mgmt_mac="$3"
  local data_mac="$4"
  local data_netdev="$5"

  if is_running "${name}"; then
    echo "[vmlab] ${name} already running (pid $(cat "${VM_DIR}/${name}.pid"))"
    return 0
  fi

  local accel_args=()
  if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel_args=(-enable-kvm -cpu host)
  else
    accel_args=(-cpu max)
  fi

  local pidfile="${VM_DIR}/${name}.pid"
  local log="${VM_DIR}/${name}-serial.log"
  local net_mode mgmt_netdev
  net_mode="$(current_net_mode)"
  if [[ "${net_mode}" == "isolated" ]]; then
    mgmt_netdev="user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:${ssh_port}-:22"
  else
    mgmt_netdev="user,id=mgmt,hostfwd=tcp:127.0.0.1:${ssh_port}-:22"
  fi
  rm -f "${pidfile}"

  "${QEMU}" \
    -name "syn4ps3-${name}" \
    "${accel_args[@]}" \
    -smp "${VM_CPUS}" \
    -m "${VM_MEM_MB}" \
    -display none \
    -monitor none \
    -daemonize \
    -pidfile "${pidfile}" \
    -serial "file:${log}" \
    -drive "file=${VM_DIR}/${name}.qcow2,format=qcow2,if=virtio" \
    -drive "file=${VM_DIR}/${name}-seed.iso,format=raw,media=cdrom,readonly=on" \
    -netdev "${mgmt_netdev}" \
    -device "virtio-net-pci,netdev=mgmt,mac=${mgmt_mac}" \
    -netdev "${data_netdev}" \
    -device "virtio-net-pci,netdev=data,mac=${data_mac},gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,mrg_rxbuf=off" \
    9>&-

  echo "[vmlab] started ${name} (pid $(cat "${pidfile}"), ssh=127.0.0.1:${ssh_port}, net=${net_mode})"
}

wait_for_ssh() {
  local name="$1"
  local port="$2"
  local deadline=$((SECONDS + VM_SSH_TIMEOUT))
  while (( SECONDS < deadline )); do
    if ! is_running "${name}"; then
      die "${name} exited unexpectedly; see ${VM_DIR}/${name}-serial.log"
    fi
    if ssh "${SSH_OPTS[@]}" -p "${port}" "${VM_USER}@127.0.0.1" "true" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  die "timed out waiting for SSH on ${name} (127.0.0.1:${port}); see ${VM_DIR}/${name}-serial.log"
}

acquire_lock() {
  if command -v flock >/dev/null 2>&1; then
    mkdir -p "${VM_DIR}"
    exec 9>"${VM_DIR}/.lock"
    if ! flock -n 9; then
      echo "[vmlab] Waiting for lock ${VM_DIR}/.lock..." >&2
      flock -w 30 9 || die "timed out waiting for ${VM_DIR}/.lock (check for another running vmlab.sh or stale QEMU process holding the lock)"
    fi
  fi
}

sync_binary() {
  local name="$1"
  local port="$2"
  if [[ -x "${SYN4PS3_BIN}" ]]; then
    local remote_tmp="/tmp/syn4ps3.$$"
    ssh "${SSH_OPTS[@]}" -p "${port}" "${VM_USER}@127.0.0.1" \
      "cat > '${remote_tmp}' && sudo install -m 0755 '${remote_tmp}' /usr/local/bin/syn4ps3; rc=\$?; rm -f '${remote_tmp}'; exit \$rc" \
      < "${SYN4PS3_BIN}"
  fi
}

cmd_up() {
  need_cmd "${QEMU}"
  need_cmd ssh
  need_cmd scp
  need_cmd ss

  ensure_base_image
  ensure_ssh_key

  make_seed_iso "target" "${TARGET_MGMT_MAC}" "${TARGET_DATA_MAC}" "${VM_TARGET_IP}"
  make_seed_iso "source" "${SOURCE_MGMT_MAC}" "${SOURCE_DATA_MAC}" "${VM_SOURCE_IP}"
  ensure_overlay "target"
  ensure_overlay "source"

  # Boot target first because it owns the L2 socket listener for the isolated link.
  launch_vm "target" "${VM_TARGET_SSH_PORT}" "${TARGET_MGMT_MAC}" "${TARGET_DATA_MAC}" \
    "socket,id=data,listen=127.0.0.1:${VM_LINK_PORT}"
  wait_for_link_listen

  launch_vm "source" "${VM_SOURCE_SSH_PORT}" "${SOURCE_MGMT_MAC}" "${SOURCE_DATA_MAC}" \
    "socket,id=data,connect=127.0.0.1:${VM_LINK_PORT}"

  echo "[vmlab] Waiting for SSH on target (:${VM_TARGET_SSH_PORT}) and source (:${VM_SOURCE_SSH_PORT})..."
  wait_for_ssh "target" "${VM_TARGET_SSH_PORT}"
  wait_for_ssh "source" "${VM_SOURCE_SSH_PORT}"

  if [[ -x "${SYN4PS3_BIN}" ]]; then
    echo "[vmlab] Deploying ${SYN4PS3_BIN} -> /usr/local/bin/syn4ps3 on both VMs..."
    sync_binary "target" "${VM_TARGET_SSH_PORT}"
    sync_binary "source" "${VM_SOURCE_SSH_PORT}"
  fi

  echo "[vmlab] Verifying isolated data-plane link (${VM_SOURCE_IP} -> ${VM_TARGET_IP} on eth-lab)..."
  ssh "${SSH_OPTS[@]}" -p "${VM_SOURCE_SSH_PORT}" "${VM_USER}@127.0.0.1" \
    "ping -I eth-lab -c 2 -W 2 ${VM_TARGET_IP}" >/dev/null

  echo "[vmlab] READY (net=$(current_net_mode)):"
  echo "  source: ssh -i ${KEY_PATH} -p ${VM_SOURCE_SSH_PORT} ${VM_USER}@127.0.0.1  (eth-lab=${VM_SOURCE_IP}/24)"
  echo "  target: ssh -i ${KEY_PATH} -p ${VM_TARGET_SSH_PORT} ${VM_USER}@127.0.0.1  (eth-lab=${VM_TARGET_IP}/24)"
  echo "  quick:  make vm-ssh-source  |  make vm-ssh-target  |  make vm-isolate  |  make vm-expose  |  make vm-down"
}

stop_vm() {
  local name="$1"
  local pidfile="${VM_DIR}/${name}.pid"
  if ! is_running "${name}"; then
    rm -f "${pidfile}"
    return 0
  fi
  local pid
  pid="$(cat "${pidfile}")"
  echo "[vmlab] Stopping ${name} (pid ${pid})..."
  kill -TERM "${pid}" 2>/dev/null || true
  local i
  for i in $(seq 1 25); do
    if ! kill -0 "${pid}" 2>/dev/null; then
      rm -f "${pidfile}"
      return 0
    fi
    sleep 0.2
  done
  kill -KILL "${pid}" 2>/dev/null || true
  rm -f "${pidfile}"
}

cmd_down() {
  stop_vm "source"
  stop_vm "target"
}

cmd_clean() {
  cmd_down
  rm -rf "${VM_DIR}"
  if [[ "${VM_PURGE_CACHE:-0}" == "1" ]]; then
    rm -rf "${VM_CACHE_DIR}"
  fi
  echo "[vmlab] Cleaned ${VM_DIR} (base image cache kept at ${VM_CACHE_DIR}; set VM_PURGE_CACHE=1 to remove)"
}

cmd_set_net_mode() {
  local mode="$1"
  mkdir -p "${VM_DIR}"
  echo "${mode}" > "${NET_MODE_FILE}"
  if is_running "source" || is_running "target"; then
    echo "[vmlab] Switching running VMs to net=${mode} (hypervisor QEMU restrict=$( [[ "${mode}" == "isolated" ]] && echo on || echo off ))..."
    cmd_down
    cmd_up
  else
    echo "[vmlab] Network mode set to ${mode} (will apply on next 'make vm-up')"
  fi
}

cmd_status() {
  local name port ip state pid net
  for name in source target; do
    if [[ "${name}" == "source" ]]; then
      port="${VM_SOURCE_SSH_PORT}"
      ip="${VM_SOURCE_IP}"
    else
      port="${VM_TARGET_SSH_PORT}"
      ip="${VM_TARGET_IP}"
    fi
    if is_running "${name}"; then
      pid="$(cat "${VM_DIR}/${name}.pid")"
      state="running (pid ${pid})"
      net="$(live_net_mode "${pid}")"
    else
      state="stopped"
      net="$(current_net_mode)"
    fi
    printf "%-8s %-20s ssh=127.0.0.1:%-5s eth-lab=%-14s net=%s\n" "${name}" "${state}" "${port}" "${ip}/24" "${net}"
  done
}

cmd_ssh() {
  local name="${1:-}"
  shift || true
  local port
  case "${name}" in
    source) port="${VM_SOURCE_SSH_PORT}" ;;
    target) port="${VM_TARGET_SSH_PORT}" ;;
    *) die "usage: $0 ssh <source|target> [command...]" ;;
  esac
  is_running "${name}" || die "${name} is not running (run 'make vm-up')"
  if [[ $# -gt 0 ]]; then
    exec ssh "${SSH_OPTS[@]}" -p "${port}" "${VM_USER}@127.0.0.1" "$@"
  else
    exec ssh -i "${KEY_PATH}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -p "${port}" "${VM_USER}@127.0.0.1"
  fi
}

case "${1:-}" in
  up) acquire_lock; cmd_up ;;
  down) acquire_lock; cmd_down ;;
  clean) acquire_lock; cmd_clean ;;
  status) cmd_status ;;
  isolate) acquire_lock; cmd_set_net_mode "isolated" ;;
  expose) acquire_lock; cmd_set_net_mode "exposed" ;;
  ssh) shift; cmd_ssh "$@" ;;
  *)
    echo "usage: $0 {up|down|clean|status|isolate|expose|ssh <source|target> [cmd...]}" >&2
    exit 2
    ;;
esac
