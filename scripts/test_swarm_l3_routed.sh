#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_swarm_l3_routed.sh must be run as root" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

NS_RTR="syn-l3-rtr"
NS_COORD="syn-l3-coord"
NS_N1="syn-l3-n1"
NS_N2="syn-l3-n2"
XDP_MODE="${XDP_MODE:-driver}"
BPFFS_MNT="/run/syn4ps3-l3-bpffs-$$"
PIN_N1="${BPFFS_MNT}/n1"
PIN_N2="${BPFFS_MNT}/n2"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-l3.XXXXXX)"
chmod 0700 "${RUN_DIR}"
SANDBOX_N1="${RUN_DIR}/sandbox-n1"
SANDBOX_N2="${RUN_DIR}/sandbox-n2"
mkdir -p "${SANDBOX_N1}" "${SANDBOX_N2}"
LOG_N1="${RUN_DIR}/n1.log"
LOG_N2="${RUN_DIR}/n2.log"
STUB_RDY_N1="${RUN_DIR}/stub-n1"
STUB_RDY_N2="${RUN_DIR}/stub-n2"
AUTH_KEY_FILE="${RUN_DIR}/auth.key"
printf '%s\n' "000102030405060708090a0b0c0d0e0f" > "${AUTH_KEY_FILE}"
chmod 0600 "${AUTH_KEY_FILE}"
PID_N1=""
PID_N2=""
PID_STUB1=""
PID_STUB2=""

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
    for ns in "${NS_COORD}" "${NS_N1}" "${NS_N2}" "${NS_RTR}"; do
        ip netns del "${ns}" 2>/dev/null || true
    done
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- l3 n1 log ---" >&2; cat "${LOG_N1}" >&2 || true
        echo "--- l3 n2 log ---" >&2; cat "${LOG_N2}" >&2 || true
    fi
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

for ns in "${NS_COORD}" "${NS_N1}" "${NS_N2}" "${NS_RTR}"; do
    ip netns del "${ns}" 2>/dev/null || true
done

echo "[1/4] Creating 4-namespace 3-subnet STRICT rp_filter=1 L3 routed topology (10.99.6.0/24 <-> rtr <-> 10.99.7.0/24 <-> rtr <-> 10.99.8.0/24)..."
ip netns add "${NS_RTR}"
ip -n "${NS_RTR}" link set lo up
ip netns exec "${NS_RTR}" sysctl -q -w net.ipv4.ip_forward=1
ip netns exec "${NS_RTR}" sysctl -q -w net.ipv4.conf.all.rp_filter=1
ip netns exec "${NS_RTR}" sysctl -q -w net.ipv4.conf.default.rp_filter=1

setup_routed_host() {
    local ns="$1" h_if="$2" r_if="$3" h_ip="$4" r_ip="$5"
    ip netns add "${ns}"
    ip link add "${h_if}" type veth peer name "${r_if}"
    ip link set "${h_if}" netns "${ns}"
    ip link set "${r_if}" netns "${NS_RTR}"
    ip -n "${ns}" link set lo up
    ip -n "${ns}" addr add "${h_ip}/24" dev "${h_if}"
    ip -n "${ns}" link set "${h_if}" up
    ip -n "${ns}" route add default via "${r_ip}"
    ip -n "${NS_RTR}" addr add "${r_ip}/24" dev "${r_if}"
    ip -n "${NS_RTR}" link set "${r_if}" up
    ip netns exec "${NS_RTR}" sysctl -q -w "net.ipv4.conf.${r_if}.rp_filter=1"
    ip netns exec "${ns}" sysctl -q -w "net.ipv4.conf.${h_if}.rp_filter=1"
}

setup_routed_host "${NS_COORD}" "veth-l3-c"  "rtr-c"  "10.99.6.2" "10.99.6.1"
setup_routed_host "${NS_N1}"    "veth-l3-n1" "rtr-n1" "10.99.7.2" "10.99.7.1"
setup_routed_host "${NS_N2}"    "veth-l3-n2" "rtr-n2" "10.99.8.2" "10.99.8.1"

if [[ "${XDP_MODE}" == "driver" ]]; then
    ip netns exec "${NS_RTR}" "${BIN}" stub --iface rtr-n1 --mode driver --ready-file "${STUB_RDY_N1}" >/dev/null 2>&1 &
    PID_STUB1=$!
    ip netns exec "${NS_RTR}" "${BIN}" stub --iface rtr-n2 --mode driver --ready-file "${STUB_RDY_N2}" >/dev/null 2>&1 &
    PID_STUB2=$!
    for _ in $(seq 1 40); do
        [[ -e "${STUB_RDY_N1}" && -e "${STUB_RDY_N2}" ]] && break
        sleep 0.05
    done
    [[ -e "${STUB_RDY_N1}" && -e "${STUB_RDY_N2}" ]] || { echo "error: L3 router XDP_PASS stubs failed" >&2; exit 1; }
fi

# Deliberately DO NOT pre-warm n1/n2 ARP caches — flush them right before testing cold-ARP zero-drop fallback!
echo "[2/4] Starting swarm nodes on distinct L3 subnets (ZERO static MACs, strict rp_filter=1, cold ARP)..."
ip netns exec "${NS_N1}" "${BIN}" swarm-node \
    --id n1 --iface veth-l3-n1 --mode "${XDP_MODE}" \
    --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
    --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --root "${SANDBOX_N1}" \
    --auth-key-file "${AUTH_KEY_FILE}" \
    --sync-listen "10.99.7.2:9997" \
    --peers "n2=10.99.8.2:9997" \
    --fwd-peers "0=10.99.8.2:9998" \
    --pin-dir "${PIN_N1}" >"${LOG_N1}" 2>&1 &
PID_N1=$!

ip netns exec "${NS_N2}" "${BIN}" swarm-node \
    --id n2 --iface veth-l3-n2 --mode "${XDP_MODE}" \
    --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
    --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --root "${SANDBOX_N2}" \
    --auth-key-file "${AUTH_KEY_FILE}" \
    --sync-listen "10.99.8.2:9997" \
    --peers "n1=10.99.7.2:9997" \
    --fwd-peers "0=10.99.7.2:9998" \
    --pin-dir "${PIN_N2}" >"${LOG_N2}" 2>&1 &
PID_N2=$!

for _ in $(seq 1 60); do
    [[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] && break
    sleep 0.05
done
[[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] || { echo "error: L3 swarm nodes failed" >&2; exit 1; }

# Flush neighbor tables on n1 and n2 to guarantee a genuinely cold ARP cache on packet #1!
ip -n "${NS_N1}" neigh flush all 2>/dev/null || true
ip -n "${NS_N2}" neigh flush all 2>/dev/null || true

echo "[3/4] Testing cold-ARP zero-drop fallback -> warm XDP FIB fast path under STRICT rp_filter=1..."
ip netns exec "${NS_COORD}" python3 - "${BIN}" "${AUTH_KEY_FILE}" <<'PY'
import json, subprocess, sys, time

bin_path, auth_key_file = sys.argv[1:3]
# --retries 0 proves packet #1 succeeds on the VERY FIRST try with ZERO packet drops even on cold ARP!
proc = subprocess.Popen(
    [bin_path, "mcp-serve", "--nodes", "n1=10.99.7.2:9998,n2=10.99.8.2:9998", "--auth-key-file", auth_key_file, "--retries", "0", "--allow-mutations"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
)

def call_tool(req_id, name, args):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}) + "\n")
    proc.stdin.flush()
    resp = json.loads(proc.stdout.readline())
    assert "error" not in resp and not resp["result"].get("isError"), f"{name} failed: {resp}"
    return json.loads(resp["result"]["content"][0]["text"])

# Packet #1 (COLD ARP, retries=0, strict rp_filter=1): MUST succeed via zero-drop v2_fwd_rb fallback & warm ARP!
cold_fwd = call_tool(9, "swarm_kernel_forward", {
    "source_node": "n1", "target_node": "n2", "peer_slot": 0,
    "source_model": 0, "target_model": 1, "action": "sys_metrics"
})
assert cold_fwd["reply_from_ip"] == "10.99.8.2", f"cold-ARP packet #1 failed: {cold_fwd}"
assert cold_fwd["hopped_in_kernel"] is True and cold_fwd["ack_verified"] is True, f"cold-ARP invalid: {cold_fwd}"
print(f"  COLD-ARP packet #1 (retries=0, strict rp_filter=1): ZERO DROP! reply_from={cold_fwd['reply_from_ip']} arp_fallback={cold_fwd['arp_fallback']} rtt={cold_fwd['total_rtt_us']}us")

# Packets #2..#6: ARP is now warm -> MUST execute on pure XDP bpf_fib_lookup fast path!
rtts = []
for i in range(5):
    fwd = call_tool(10 + i, "swarm_kernel_forward", {
        "source_node": "n1", "target_node": "n2", "peer_slot": 0,
        "source_model": 0, "target_model": 1, "action": "sys_metrics"
    })
    assert fwd["reply_from_ip"] == "10.99.8.2", f"expected L3 routed reply from 10.99.8.2, got {fwd}"
    assert fwd["hopped_in_kernel"] is True and fwd["fib_routed"] is True and fwd["arp_fallback"] is False and fwd["ack_verified"] is True, f"warm FIB fast path expected: {fwd}"
    rtts.append(fwd["total_rtt_us"])
rtts.sort()
print(f"  WARM-ARP packets #2..#6 (strict rp_filter=1): fib_routed=True reply_from={fwd['reply_from_ip']} median_rtt={rtts[len(rtts)//2]}us")

# Reverse direction: n2 (10.99.8.2) -> n1 (10.99.7.2) -> coord (10.99.6.2)
fwd_rev = call_tool(20, "swarm_kernel_forward", {
    "source_node": "n2", "target_node": "n1", "peer_slot": 0,
    "source_model": 0, "target_model": 1, "action": "fs_write"
})
assert fwd_rev["reply_from_ip"] == "10.99.7.2" and fwd_rev["fib_routed"] is True and fwd_rev["ack_verified"] is True
print(f"  L3 reverse XDP forward (n2 -> n1 -> coord, strict rp_filter=1): fib_routed=True reply_from={fwd_rev['reply_from_ip']} rtt={fwd_rev['total_rtt_us']}us")

# 3. Cross-subnet SYNK KV replication & distributed quorum lock across L3 router
call_tool(30, "swarm_kv", {"nodes": ["n1"], "op": "put", "key": "l3:route", "value": "cross-subnet-ok"})
time.sleep(0.05)
got = call_tool(31, "swarm_kv", {"nodes": ["n2"], "op": "get", "key": "l3:route"})
assert got[0]["data_utf8"] == "cross-subnet-ok", f"cross-subnet KV failed: {got}"
lk = call_tool(32, "swarm_lock", {"nodes": ["n1"], "op": "acquire", "lock": "l3-global-lock", "ttl_ms": 5000})
assert lk[0]["acquired"] is True
lk_deny = call_tool(33, "swarm_lock", {"nodes": ["n2"], "op": "acquire", "lock": "l3-global-lock", "ttl_ms": 5000})
assert lk_deny[0]["acquired"] is False and lk_deny[0]["status"] == 5
print(f"  L3 cross-subnet SYNK KV & quorum lock PASSED (n1 acquired tok={lk[0]['token']}, n2 denied BUSY)")

proc.stdin.close()
proc.wait(timeout=5)
PY

echo "[4/4] Verifying live kernel bpf_fib_lookup hit counters on BOTH L3 swarm nodes..."
s1="$(ip netns exec "${NS_N1}" "${BIN}" v2-stats --pin-dir "${PIN_N1}")"
s2="$(ip netns exec "${NS_N2}" "${BIN}" v2-stats --pin-dir "${PIN_N2}")"
echo "  Node 1 (10.99.7.2) stats: ${s1}"
echo "  Node 2 (10.99.8.2) stats: ${s2}"
grep -q "err=0" <<<"${s1}" && grep -q "err=0" <<<"${s2}"
grep -Eq "fib_hit=[1-9]" <<<"${s1}" && grep -Eq "fib_hit=[1-9]" <<<"${s2}"
echo "ALL STRICT rp_filter=1 L3 ROUTED XDP FIB & SWARM CHECKS PASSED (mode=${XDP_MODE})"
