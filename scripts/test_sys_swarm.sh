#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_sys_swarm.sh must be run as root (e.g. sudo ./scripts/test_sys_swarm.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

TMPDIR="$(mktemp -d /tmp/syn4ps3-swarm-e2e.XXXXXX)"
chmod 0700 "${TMPDIR}"
PIN="/sys/fs/bpf/syn4ps3_swarm_e2e_$$"
MODEL="${ROOT_DIR}/testdata/v2_sys_model.json"
SWARM_MODEL="${ROOT_DIR}/testdata/v2_swarm_model.json"
BASE_PORT="$(( 23000 + ($$ % 20000) ))"
MPORT="${BASE_PORT}"
PA_SYNC="${BASE_PORT}"
PB_SYNC="$(( BASE_PORT + 1 ))"
# swarm-node (cmd/syn4ps3/swarm.go) always attaches its XDP v2 program to
# --iface; there is no userspace-only listen flag. The XDP parser matches UDP
# dport V2_PORT (9998 in bpf/v2_core.h), so the coordinator must address
# peer-a on 9998. Mesh replication still uses the per-run --sync-listen port.
PA_XDP="9998"
IF_B="synb$$"
IF_BP="synbp$$"
KEY_FILE="${TMPDIR}/auth.key"
LOGIN=""
SERVE_PID=""
PEER_A_PID=""
PEER_B_PID=""

cleanup() {
    local rc=$?
    for pid in "${PEER_B_PID}" "${PEER_A_PID}" "${SERVE_PID}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    ip link del "${IF_B}" 2>/dev/null || true
    ip link del "${IF_BP}" 2>/dev/null || true
    rm -rf "${PIN}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- sys serve log ---" >&2
        cat "${TMPDIR}/serve.log" >&2 || true
        echo "--- peer-a log ---" >&2
        cat "${TMPDIR}/peer-a.log" >&2 || true
        echo "--- peer-b log ---" >&2
        cat "${TMPDIR}/peer-b.log" >&2 || true
        echo "--- blob sync log ---" >&2
        cat "${TMPDIR}/mcp.log" >&2 || true
    fi
    rm -rf "${TMPDIR}"
    exit "${rc}"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

json_stats() {
    "${BIN}" sys-stats --pin-dir "${PIN}" --json
}

json_field() {
    local payload="$1" key="$2"
    if command -v jq >/dev/null 2>&1; then
        printf '%s' "${payload}" | jq -r ".${key}"
    else
        printf '%s' "${payload}" | sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p"
    fi
}

start_peer_a() {
    local sign_epoch="$1"
    "${BIN}" swarm-node \
        --id peer-a --iface lo --mode generic \
        --swarm-model "${SWARM_MODEL}" \
        --root "${TMPDIR}/root-a" \
        --auth-key-file "${KEY_FILE}" \
        --sync-listen "127.0.0.1:${PA_SYNC}" \
        --peers "peer-b=127.0.0.1:${PB_SYNC}" \
        --pin-dir "${PIN}/swarm-a" \
        --sys-pin-dir "${PIN}" \
        --sys-model-privkey "${TMPDIR}/sys.priv" \
        --sys-sign-epoch "${sign_epoch}" \
        > "${TMPDIR}/peer-a.log" 2>&1 &
    PEER_A_PID=$!
    local ready=0
    for _ in $(seq 1 100); do
        if ! kill -0 "${PEER_A_PID}" 2>/dev/null; then
            fail "peer-a exited early (sign_epoch=${sign_epoch})"
        fi
        if grep -q 'swarm-node ready id=peer-a' "${TMPDIR}/peer-a.log" 2>/dev/null; then
            ready=1
            break
        fi
        sleep 0.1
    done
    [[ "${ready}" -eq 1 ]] || fail "timed out waiting for peer-a readiness"
}

stop_peer_a() {
    if [[ -n "${PEER_A_PID}" ]] && kill -0 "${PEER_A_PID}" 2>/dev/null; then
        kill -TERM "${PEER_A_PID}" 2>/dev/null || true
        wait "${PEER_A_PID}" 2>/dev/null || true
    fi
    PEER_A_PID=""
}

blob_sync() {
    # blob_sync <src_node> <model_id> <sandbox_path>
    local src="$1" mid="$2" path="$3"
    local req
    req="$(printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"swarm_blob_sync","arguments":{"source_node":"%s","kind":"sys_model","model_id":%s,"path":"%s"}}}' "${src}" "${mid}" "${path}")"
    printf '%s\n' "${req}" | "${BIN}" mcp-serve \
        --nodes "${src}=127.0.0.1:${PA_XDP}" \
        --auth-key-file "${KEY_FILE}" \
        --allow-mutations \
        --audit-log=false \
        > "${TMPDIR}/mcp.json" 2> "${TMPDIR}/mcp.log"
}

wait_active_slot() {
    local want="$1" timeout_steps="${2:-100}"
    local slot
    for _ in $(seq 1 "${timeout_steps}"); do
        slot="$(json_field "$(json_stats)" active_slot)"
        if [[ "${slot}" == "${want}" ]]; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

echo "[setup] Creating bpffs pin dir ${PIN} and workdir ${TMPDIR}..."
mkdir -p "${PIN}"
mkdir -p "${PIN}/swarm-a" "${PIN}/swarm-b"
mkdir -p "${TMPDIR}/root-a/state" "${TMPDIR}/root-b/state"
chmod 0700 "${TMPDIR}/root-a" "${TMPDIR}/root-b"

echo "[setup] Generating Ed25519 keypair and signing sys models at epoch 2 and epoch 1..."
"${BIN}" sys-keygen --out-priv "${TMPDIR}/sys.priv" --out-pub "${TMPDIR}/sys.pub" >/dev/null
"${BIN}" sys-sign --model "${MODEL}" --key "${TMPDIR}/sys.priv" --epoch 2 --out "${TMPDIR}/model_e2.syns" >/dev/null
"${BIN}" sys-sign --model "${MODEL}" --key "${TMPDIR}/sys.priv" --epoch 1 --out "${TMPDIR}/model_e1.syns" >/dev/null
cp "${TMPDIR}/model_e2.syns" "${TMPDIR}/root-a/state/model_e2.syns"
cp "${TMPDIR}/model_e1.syns" "${TMPDIR}/root-a/state/model_e1.syns"

# 32-hex-char (128-bit) SipHash-2-4 PSK shared by mesh, coordinator and both peers.
printf '%s\n' "000102030405060708090a0b0c0d0e0f" > "${KEY_FILE}"
chmod 0600 "${KEY_FILE}"

echo "[1/5] Starting sys-serve (audit, epoch-1 signed model, min-epoch 1) pinned to ${PIN}..."
"${BIN}" sys-serve \
    --weights "${TMPDIR}/model_e1.syns" \
    --enforce audit \
    --pin-dir "${PIN}" \
    --sys-model-pubkey "${TMPDIR}/sys.pub" \
    --min-epoch 1 \
    --metrics-listen "127.0.0.1:${MPORT}" \
    > "${TMPDIR}/serve.out" 2> "${TMPDIR}/serve.log" &
SERVE_PID=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "${SERVE_PID}" 2>/dev/null; then
        fail "sys-serve exited early"
    fi
    if [[ -e "${PIN}/sys_ctrl_map" ]] && json_stats >/dev/null 2>&1 && \
        [[ "$(curl -fsS "http://127.0.0.1:${MPORT}/healthz" 2>/dev/null || true)" == "ok" ]]; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "${ready}" -eq 1 ]] || fail "timed out waiting for sys-serve readiness"

SLOT0="$(json_field "$(json_stats)" active_slot)"
[[ "${SLOT0}" == "0" ]] || fail "expected initial active_slot 0, got ${SLOT0}"
METRICS="$(curl -fsS "http://127.0.0.1:${MPORT}/metrics")"
grep -q 'syn4ps3_sys_model_info' <<<"${METRICS}" || fail "metrics missing syn4ps3_sys_model_info"
grep -q 'syn4ps3_sys_events_total' <<<"${METRICS}" || fail "metrics missing syn4ps3_sys_events_total"
echo "  active_slot=${SLOT0}; metrics expose syn4ps3_sys_model_info + syn4ps3_sys_events_total"

echo "[2/5] Starting live swarm-node peer-a (lo, sign epoch 2) and peer-b (veth, min epoch 2)..."
# peer-a attaches XDP generic to loopback; peer-b gets a private veth backing
# interface so both live XDP nodes can coexist on one host.
ip link add "${IF_B}" type veth peer name "${IF_BP}"
ip link set "${IF_B}" up
ip link set "${IF_BP}" up

start_peer_a 2

"${BIN}" swarm-node \
    --id peer-b --iface "${IF_B}" --mode generic \
    --swarm-model "${SWARM_MODEL}" \
    --root "${TMPDIR}/root-b" \
    --auth-key-file "${KEY_FILE}" \
    --sync-listen "127.0.0.1:${PB_SYNC}" \
    --peers "peer-a=127.0.0.1:${PA_SYNC}" \
    --pin-dir "${PIN}/swarm-b" \
    --sys-pin-dir "${PIN}" \
    --sys-model-pubkey "${TMPDIR}/sys.pub" \
    --sys-min-epoch 2 \
    --canary-window 1s \
    --canary-max-deny-spike 5 \
    > "${TMPDIR}/peer-b.log" 2>&1 &
PEER_B_PID=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "${PEER_B_PID}" 2>/dev/null; then
        fail "peer-b exited early"
    fi
    if grep -q 'swarm-node ready id=peer-b' "${TMPDIR}/peer-b.log" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "${ready}" -eq 1 ]] || fail "timed out waiting for peer-b readiness"

echo "[3/5] Triggering live blob_sync of model_e2.syns (epoch=2) from peer-a -> peer-b..."
blob_sync peer-a 0 "state/model_e2.syns"

echo "[4/5] Polling pinned sys_stats for active_slot flip 0 -> 1..."
if ! wait_active_slot 1 100; then
    fail "active_slot did not flip 0 -> 1 within 10s after signed SYNK sys_model hot-swap"
fi
echo "  active_slot flipped 0 -> 1 via signed SYNS v2 (epoch=2) hot-swap"

echo "[5/5] Attempting anti-rollback push of model_e1.syns (epoch=1)..."
# Restart peer-a signing at epoch 1 so the older epoch-1 envelope is actually
# delivered; peer-b must reject it for rollout below its raised epoch floor.
stop_peer_a
start_peer_a 1
blob_sync peer-a 0 "state/model_e1.syns"
sleep 1.0
SLOT_AFTER="$(json_field "$(json_stats)" active_slot)"
[[ "${SLOT_AFTER}" == "1" ]] || \
    fail "active_slot changed to ${SLOT_AFTER} after epoch-1 rollback attempt (expected 1)"
echo "  active_slot stayed 1; epoch-1 rollback rejected"

echo "PASS: live sys swarm signed SYNK hot-swap & anti-rollback E2E passed"
