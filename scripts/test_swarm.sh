#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_swarm.sh must be run as root (e.g. sudo ./scripts/test_swarm.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

BR="br-syn-sw"
NS_COORD="syn-sw-coord"
NS_N1="syn-sw-n1"
NS_N2="syn-sw-n2"
IP_COORD="10.99.5.1"
IP_N1="10.99.5.2"
IP_N2="10.99.5.3"
XDP_MODE="${XDP_MODE:-driver}"
BPFFS_MNT="/run/syn4ps3-swarm-bpffs-$$"
PIN_N1="${BPFFS_MNT}/n1"
PIN_N2="${BPFFS_MNT}/n2"
RUN_DIR="$(mktemp -d /tmp/syn4ps3-swarm.XXXXXX)"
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
    ip netns del "${NS_COORD}" 2>/dev/null || true
    ip netns del "${NS_N1}" 2>/dev/null || true
    ip netns del "${NS_N2}" 2>/dev/null || true
    ip link del "${BR}" 2>/dev/null || true
    for lk in brp-sw-c brp-sw-n1 brp-sw-n2; do
        ip link del "${lk}" 2>/dev/null || true
    done
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- node 1 log ---" >&2; cat "${LOG_N1}" >&2 || true
        echo "--- node 2 log ---" >&2; cat "${LOG_N2}" >&2 || true
    fi
    rm -rf "${RUN_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

for ns in "${NS_COORD}" "${NS_N1}" "${NS_N2}"; do
    ip netns del "${ns}" 2>/dev/null || true
done
ip link del "${BR}" 2>/dev/null || true

echo "[1/6] Creating 3-namespace L2 swarm fabric (${NS_COORD} <-> ${BR} <-> ${NS_N1}, ${NS_N2}, mode=${XDP_MODE})..."
ip link add "${BR}" type bridge
ip link set "${BR}" up

setup_peer() {
    local ns="$1" veth="$2" brport="$3" ipaddr="$4"
    ip netns add "${ns}"
    ip link add "${veth}" type veth peer name "${brport}"
    ip link set "${veth}" netns "${ns}"
    ip link set "${brport}" master "${BR}"
    ip link set "${brport}" up
    ip -n "${ns}" link set lo up
    ip -n "${ns}" addr add "${ipaddr}/24" dev "${veth}"
    ip -n "${ns}" link set "${veth}" up
}

setup_peer "${NS_COORD}" "veth-sw-c"  "brp-sw-c"  "${IP_COORD}"
setup_peer "${NS_N1}"    "veth-sw-n1" "brp-sw-n1" "${IP_N1}"
setup_peer "${NS_N2}"    "veth-sw-n2" "brp-sw-n2" "${IP_N2}"

if [[ "${XDP_MODE}" == "driver" ]]; then
    "${BIN}" stub --iface brp-sw-n1 --mode driver --ready-file "${STUB_RDY_N1}" >/dev/null 2>&1 &
    PID_STUB1=$!
    "${BIN}" stub --iface brp-sw-n2 --mode driver --ready-file "${STUB_RDY_N2}" >/dev/null 2>&1 &
    PID_STUB2=$!
    for _ in $(seq 1 40); do
        [[ -e "${STUB_RDY_N1}" && -e "${STUB_RDY_N2}" ]] && break
        sleep 0.05
    done
    [[ -e "${STUB_RDY_N1}" && -e "${STUB_RDY_N2}" ]] || { echo "error: XDP_PASS stubs failed to attach" >&2; exit 1; }
fi

MAC_N1="$(ip -n "${NS_N1}" link show veth-sw-n1 | awk '/link\/ether/ {print $2}')"
MAC_N2="$(ip -n "${NS_N2}" link show veth-sw-n2 | awk '/link\/ether/ {print $2}')"

ip netns exec "${NS_COORD}" ping -c 1 -W 2 "${IP_N1}" >/dev/null
ip netns exec "${NS_COORD}" ping -c 1 -W 2 "${IP_N2}" >/dev/null
ip netns exec "${NS_N1}" ping -c 1 -W 2 "${IP_N2}" >/dev/null

# Pre-seed a 4 KiB binary artifact in n1's sandbox for multi-KB SYNK blob sync proof
mkdir -p "${SANDBOX_N1}/state"
python3 -c 'import sys; open(sys.argv[1], "wb").write(bytes((i*41+7)&0xFF for i in range(4096)))' "${SANDBOX_N1}/state/big.bin"

echo "[2/6] Starting native ${XDP_MODE}-mode XDP swarm nodes (n1, n2) with SYNK mesh, XDP forward routes & n2 --auto-adapt..."
ip netns exec "${NS_N1}" "${BIN}" swarm-node \
    --id n1 --iface veth-sw-n1 --mode "${XDP_MODE}" \
    --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
    --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --root "${SANDBOX_N1}" \
    --auth-key-file "${AUTH_KEY_FILE}" \
    --sync-listen "${IP_N1}:9997" \
    --peers "n2=${IP_N2}:9997" \
    --fwd-peers "0=${IP_N2}:9998" \
    --pin-dir "${PIN_N1}" >"${LOG_N1}" 2>&1 &
PID_N1=$!

ip netns exec "${NS_N2}" "${BIN}" swarm-node \
    --id n2 --iface veth-sw-n2 --mode "${XDP_MODE}" \
    --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
    --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --root "${SANDBOX_N2}" \
    --auth-key-file "${AUTH_KEY_FILE}" \
    --sync-listen "${IP_N2}:9997" \
    --peers "n1=${IP_N1}:9997" \
    --fwd-peers "0=${IP_N1}:9998" \
    --auto-adapt \
    --pin-dir "${PIN_N2}" >"${LOG_N2}" 2>&1 &
PID_N2=$!

for _ in $(seq 1 60); do
    [[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] && break
    sleep 0.05
done
[[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] || { echo "error: swarm nodes failed to initialize" >&2; exit 1; }

echo "[3/6] Proving cold-ARP zero-drop v2_fwd_rb fallback (retries=0, deleted peer & coord ARP entries)..."
# Delete n1's ARP entry for n2 AND n2's ARP entry for coord so BOTH Hop 1 and Hop 2 hit BPF_FIB_LKUP_RET_NO_NEIGH!
ip -n "${NS_N1}" neigh del "${IP_N2}" dev veth-sw-n1 2>/dev/null || true
ip -n "${NS_N2}" neigh del "${IP_COORD}" dev veth-sw-n2 2>/dev/null || true

ip netns exec "${NS_COORD}" python3 - "${BIN}" "${IP_N1}:9998" "${IP_N2}:9998" "${AUTH_KEY_FILE}" "${IP_N2}" <<'PY'
import json, subprocess, sys

bin_path, n1_addr, n2_addr, auth_key_file, ip_n2 = sys.argv[1:6]
proc = subprocess.Popen(
    [bin_path, "mcp-serve", "--nodes", f"n1={n1_addr},n2={n2_addr}", "--auth-key-file", auth_key_file, "--retries", "0"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
)

def call_tool(req_id, name, args):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}) + "\n")
    proc.stdin.flush()
    resp = json.loads(proc.stdout.readline())
    assert "error" not in resp and not resp["result"].get("isError"), f"{name} failed: {resp}"
    return json.loads(resp["result"]["content"][0]["text"])

# Packet #1 with cold ARP & retries=0 MUST succeed via zero-drop v2_fwd_rb fallback and warm ARP!
cold = call_tool(1, "swarm_kernel_forward", {
    "source_node": "n1", "target_node": "n2", "peer_slot": 0,
    "source_model": 0, "target_model": 1, "action": "sys_metrics"
})
assert cold["reply_from_ip"] == ip_n2 and cold["hopped_in_kernel"] is True and cold["ack_verified"] is True, f"cold-ARP failed: {cold}"
assert cold["arp_fallback"] is True, f"expected cold-ARP Hop-2 fallback (arp_fallback=True), got {cold}"

# Packet #2 immediately hits pure XDP bpf_fib_lookup fast path (arp_fallback=False, fib_routed=True)!
warm = call_tool(2, "swarm_kernel_forward", {
    "source_node": "n1", "target_node": "n2", "peer_slot": 0,
    "source_model": 0, "target_model": 1, "action": "sys_metrics"
})
assert warm["reply_from_ip"] == ip_n2 and warm["fib_routed"] is True and warm["arp_fallback"] is False and warm["ack_verified"] is True, f"warm-ARP fast path failed: {warm}"
print(f"  COLD-ARP zero-drop proof (retries=0): pkt#1 arp_fallback=True rtt={cold['total_rtt_us']}us -> pkt#2 fib_routed=True rtt={warm['total_rtt_us']}us")
proc.stdin.close()
proc.wait(timeout=5)
PY

echo "[4/6] Driving live 14-tool MCP JSON-RPC 2.0 LLM bridge across the native ${XDP_MODE}-mode XDP swarm..."
ip netns exec "${NS_COORD}" python3 - "${BIN}" "${IP_N1}:9998" "${IP_N2}:9998" "${AUTH_KEY_FILE}" "${IP_N2}" <<'PY'
import json, subprocess, sys, time

bin_path, n1_addr, n2_addr, auth_key_file, ip_n2 = sys.argv[1:6]
proc = subprocess.Popen(
    [bin_path, "mcp-serve", "--nodes", f"n1={n1_addr},n2={n2_addr}", "--auth-key-file", auth_key_file, "--allow-mutations"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
)

def rpc(req_id, method, params=None):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "MCP server closed stdout unexpectedly"
    resp = json.loads(line)
    assert "error" not in resp, f"MCP error on {method}: {resp}"
    return resp["result"]

def call_tool(req_id, name, args):
    res = rpc(req_id, "tools/call", {"name": name, "arguments": args})
    assert not res.get("isError"), f"tool {name} failed: {res}"
    return json.loads(res["content"][0]["text"])

init = rpc(1, "initialize", {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test-llm", "version": "1.0"}})
assert init["serverInfo"]["name"] == "syn4ps3-xdp-swarm"

tools = rpc(2, "tools/list")["tools"]
tool_names = {t["name"] for t in tools}
expected_tools = {
    "swarm_ping", "swarm_dispatch_latent", "swarm_fs_op", "swarm_sys_metrics",
    "swarm_kv", "swarm_latent_relay", "swarm_plugin_load", "swarm_plugin_unload",
    "swarm_plugin_exec", "swarm_lock", "swarm_plugin_telemetry", "swarm_adapt",
    "swarm_kernel_forward", "swarm_blob_sync"
}
assert expected_tools <= tool_names, f"missing tools: {expected_tools - tool_names}"
print(f"  MCP initialized: {len(tools)} XDP swarm tools advertised")

pings = call_tool(3, "swarm_ping", {})
assert len(pings) == 2 and all(p["ok"] for p in pings), f"ping failed: {pings}"
print(f"  swarm_ping (driver mode): n1={pings[0]['rtt_us']}us n2={pings[1]['rtt_us']}us")

# Parallel binary latent FS write + read + list + sandbox escape block
wr = call_tool(4, "swarm_fs_op", {"op": "write", "path": "state/beacon.bin", "content": "SYNAPSE-MACHINE-SPEED"})
assert len(wr) == 2
for r in wr:
    assert r["xdp_action_name"] == "fs_write" and r["xdp_dispatched"] and r["xdp_ack_verified"] and r["actuator_status"] == 0, f"fs_write failed: {r}"
rd = call_tool(5, "swarm_fs_op", {"op": "read", "path": "state/beacon.bin"})
assert all(r["data_utf8"] == "SYNAPSE-MACHINE-SPEED" for r in rd)
esc = call_tool(6, "swarm_fs_op", {"nodes": ["n1"], "op": "read", "path": "../../etc/passwd"})
assert esc[0]["actuator_status"] == 1
print(f"  swarm_fs_op: parallel write/read ok (n1 xdp={wr[0]['xdp_rtt_us']}us), traversal blocked (status=1)")

# --- Track 1: Zero-Copy XDP-to-XDP Triangular Kernel Forwarding (n1 XDP -> n2 XDP -> coord) ---
rel = call_tool(7, "swarm_latent_relay", {"source_node": "n1", "target_node": "n2", "source_action": "sys_metrics", "target_model": 1})
assert rel["source_node"] == "n1" and rel["target_node"] == "n2" and len(rel["latent_vec"]) == 64

fwd_rtts = []
for i in range(10):
    fwd = call_tool(700 + i, "swarm_kernel_forward", {
        "source_node": "n1", "target_node": "n2", "peer_slot": 0,
        "source_model": 0, "target_model": 1, "action": "sys_metrics"
    })
    assert fwd["reply_from_ip"] == ip_n2, f"expected triangular reply directly from {ip_n2}, got {fwd}"
    assert fwd["hopped_in_kernel"] is True and fwd["fib_routed"] is True and fwd["ack_verified"] is True, f"kernel forward invalid: {fwd}"
    fwd_rtts.append(fwd["total_rtt_us"])
fwd_rtts.sort()
print(f"  zero-copy XDP-to-XDP forward (n1->n2->coord): reply_from={fwd['reply_from_ip']} fib_routed=True hop1_pred={fwd['hop1_pred']} hop2_pred={fwd['hop2_pred']}({fwd['hop2_class']}) median_rtt={fwd_rtts[len(fwd_rtts)//2]}us vs userspace_relay={rel['relay_rtt_us']}us")

# --- Track 3a: Peer-to-peer binary SYNK KV replication + distributed quorum locking ---
kvp = call_tool(8, "swarm_kv", {"nodes": ["n1"], "op": "put", "key": "swarm_epoch", "value": "epoch-77"})
assert kvp[0]["xdp_action_name"] == "kv_state" and kvp[0]["xdp_ack_verified"] and kvp[0]["actuator_status"] == 0
time.sleep(0.05)
kvg = call_tool(9, "swarm_kv", {"nodes": ["n2"], "op": "get", "key": "swarm_epoch"})
assert kvg[0]["data_utf8"] == "epoch-77"
dig = call_tool(90, "swarm_kv", {"op": "digest"})
assert dig[0]["state_digest_hex"] == dig[1]["state_digest_hex"] and dig[0]["live_keys"] == 1

lk1 = call_tool(91, "swarm_lock", {"nodes": ["n1"], "op": "acquire", "lock": "deploy-slot", "ttl_ms": 5000})
assert lk1[0]["acquired"] is True and lk1[0]["holder"] == "n1"
tok1 = lk1[0]["token"]
lk2 = call_tool(92, "swarm_lock", {"nodes": ["n2"], "op": "acquire", "lock": "deploy-slot", "ttl_ms": 5000})
assert lk2[0]["acquired"] is False and lk2[0]["status"] == 5 and lk2[0]["holder"] == "n1"
call_tool(93, "swarm_lock", {"nodes": ["n1"], "op": "release", "lock": "deploy-slot", "token": tok1})
time.sleep(0.05)
lk3 = call_tool(94, "swarm_lock", {"nodes": ["n2"], "op": "acquire", "lock": "deploy-slot", "ttl_ms": 5000})
assert lk3[0]["acquired"] is True and lk3[0]["holder"] == "n2" and lk3[0]["token"] > tok1
call_tool(95, "swarm_lock", {"nodes": ["n2"], "op": "release", "lock": "deploy-slot", "token": lk3[0]["token"]})
print(f"  SYNK KV & distributed lock: converged digest={dig[0]['state_digest_hex']}, lock n1(tok={tok1}) -> n2 BUSY -> n2(tok={lk3[0]['token']})")

# --- Dynamic eBPF Plugins + Autonomous Kernel & Unattended Background Adaptation ---
empty = call_tool(12, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 0, "payload": "hello"})
assert empty[0]["loaded"] is False and empty[0]["ack_verified"] is True

ld0 = call_tool(13, "swarm_plugin_load", {"slot": 0, "module": "mod_entropy_probe", "adapt_thresh": 2, "adapt_step": 20})
assert all(r["actuator_status"] == 0 for r in ld0)

low_ent = call_tool(14, "swarm_plugin_exec", {"slot": 0, "payload": "A" * 64})
high_bytes = bytes((i * 73 + 19) & 0xFF for i in range(64)).hex()
high_ent1 = call_tool(15, "swarm_plugin_exec", {"slot": 0, "payload_hex": high_bytes})
high_ent2 = call_tool(150, "swarm_plugin_exec", {"slot": 0, "payload_hex": high_bytes})
assert all(r["loaded"] and r["ack_verified"] and r["fields"]["adapt_triggered"] is True for r in high_ent2)

tel_n1 = call_tool(151, "swarm_plugin_telemetry", {"nodes": ["n1"]})
assert tel_n1[0]["conf_threshold"] == 80 and tel_n1[0]["slots"][0]["adapt_events"] == 1
adp = call_tool(152, "swarm_adapt", {"nodes": ["n1"], "mode": "apply", "target_class": 6, "bias_delta": 8, "conf_step": 12})
assert adp[0]["status"] == 0 and adp[0]["active_slot"] == 1 and adp[0]["conf_threshold"] == 92

# Unattended --auto-adapt proof on n2 (ZERO calls to swarm_adapt on n2!):
time.sleep(0.30)
tel_n2 = call_tool(153, "swarm_plugin_telemetry", {"nodes": ["n2"]})
assert tel_n2[0]["micro_updates"] >= 1 and tel_n2[0]["active_slot"] == 1, f"n2 unattended --auto-adapt did not fire: {tel_n2}"
auto_audit_on_n1 = call_tool(154, "swarm_kv", {"nodes": ["n1"], "op": "get", "key": "adapt:last:n2"})
assert auto_audit_on_n1[0]["actuator_status"] == 0 and "updates=1" in auto_audit_on_n1[0]["data_utf8"], f"n2 auto-adapt audit missing on n1: {auto_audit_on_n1}"
print(f"  unattended --auto-adapt (n2): fired autonomously (active_slot=1 conf={tel_n2[0]['conf_threshold']} updates={tel_n2[0]['micro_updates']}), audit replicated to n1='{auto_audit_on_n1[0]['data_utf8']}'")

# --- Dual-signature mod_pattern_guard (\x7fELF + MZ\x90\x00) + mod_xor_cipher ---
call_tool(16, "swarm_plugin_load", {"nodes": ["n1"], "slot": 1, "module": "mod_pattern_guard", "param0": 0x7f454c46, "param1": 0, "param2": 0x4d5a9000})
pat_miss = call_tool(17, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 1, "payload": "normal-benign-traffic-payload"})
elf_hex = ("00" * 12) + "7f454c46" + ("11" * 16)
pe_hex = ("00" * 6) + "4d5a9000" + ("22" * 10)
pat_hit1 = call_tool(18, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 1, "payload_hex": elf_hex})
pat_hit2 = call_tool(181, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 1, "payload_hex": pe_hex})
assert pat_miss[0]["fields"]["matched"] is False
assert pat_hit1[0]["fields"]["matched"] is True and pat_hit1[0]["fields"]["first_offset"] == 12 and pat_hit1[0]["fields"]["sig_mask"] == 1
assert pat_hit2[0]["fields"]["matched"] is True and pat_hit2[0]["fields"]["first_offset"] == 6 and pat_hit2[0]["fields"]["sig_mask"] == 2
print(f"  dual-sig mod_pattern_guard(slot 1): benign=False, ELF@12(mask=1), PE-MZ@6(mask=2) (rtt={pat_hit2[0]['rtt_us']}us)")

call_tool(19, "swarm_plugin_load", {"nodes": ["n2"], "slot": 2, "module": "mod_xor_cipher", "param0": 0x5A})
src_msg = b"SYN4PS3-XDP-XOR"
xr = call_tool(20, "swarm_plugin_exec", {"nodes": ["n2"], "slot": 2, "payload": src_msg.decode()})
want_xor = bytes(b ^ 0x5A for b in src_msg)
assert xr[0]["fields"]["transformed_hex"] == want_xor.hex()

# --- Track 4: Multi-KB Binary Blob & Live 2,928-byte v2_model Weight Sync over SYNK ---
bs_file = call_tool(21, "swarm_blob_sync", {"source_node": "n1", "kind": "file", "path": "state/big.bin"})
assert bs_file[0]["actuator_status"] == 0 and "bytes=4096" in bs_file[0]["data_utf8"] and "acked=1" in bs_file[0]["data_utf8"], f"blob file sync failed: {bs_file}"
bs_model = call_tool(22, "swarm_blob_sync", {"source_node": "n1", "kind": "model", "model_id": 0})
assert bs_model[0]["actuator_status"] == 0 and "bytes=2928" in bs_model[0]["data_utf8"] and "acked=1" in bs_model[0]["data_utf8"], f"blob model sync failed: {bs_model}"
time.sleep(0.05)
m_audit = call_tool(23, "swarm_kv", {"nodes": ["n1"], "op": "get", "key": "blob:model:n2"})
assert m_audit[0]["actuator_status"] == 0 and "bytes=2928" in m_audit[0]["data_utf8"], f"n2 live model hot-swap audit missing: {m_audit}"
print(f"  SYNK multi-KB blob & live model sync: 4096B file + 2928B v2_model streamed & hot-swapped on n2 ({m_audit[0]['data_utf8']})")

proc.stdin.close()
proc.wait(timeout=5)
PY

echo "[4/6] Running Track 2 chaos test: SYNK anti-entropy self-healing under 30% tc netem packet loss..."
if command -v tc >/dev/null 2>&1; then
    ip netns exec "${NS_N1}" tc qdisc add dev veth-sw-n1 root netem loss 30%
    ip netns exec "${NS_COORD}" python3 - "${BIN}" "${IP_N1}:9998" "${IP_N2}:9998" "${AUTH_KEY_FILE}" <<'PY'
import json, subprocess, sys, time

bin_path, n1_addr, n2_addr, auth_key_file = sys.argv[1:5]
proc = subprocess.Popen(
    [bin_path, "mcp-serve", "--nodes", f"n1={n1_addr},n2={n2_addr}", "--auth-key-file", auth_key_file, "--allow-mutations"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
)

def call_tool(req_id, name, args):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}) + "\n")
    proc.stdin.flush()
    resp = json.loads(proc.stdout.readline())
    assert "error" not in resp and not resp["result"].get("isError"), f"{name} failed: {resp}"
    return json.loads(resp["result"]["content"][0]["text"])

# Write 8 keys on n1 while 30% of egress UDP frames on n1 (including SYNK) are dropped by tc netem!
for i in range(8):
    for attempt in range(4):
        wres = call_tool(10 + i * 10 + attempt, "swarm_kv", {"nodes": ["n1"], "op": "put", "key": f"chaos:k{i}", "value": f"val-{i}"})
        if not wres[0].get("error") and wres[0]["actuator_status"] == 0:
            break
    assert not wres[0].get("error") and wres[0]["actuator_status"] == 0, f"chaos put k{i} failed: {wres}"

# Wait for periodic signed SYNK digest gossip + anti-entropy snapshot pull to heal any drops
converged = False
for _ in range(40):
    dig = call_tool(250, "swarm_kv", {"op": "digest"})
    if (not dig[0].get("error") and not dig[1].get("error") and
            dig[0]["state_digest_hex"] == dig[1]["state_digest_hex"] and dig[1]["live_keys"] >= 13):
        converged = True
        break
    time.sleep(0.10)
assert converged, f"SYNK anti-entropy failed to converge under 30% packet loss: {dig}"
for i in range(8):
    r = call_tool(300 + i, "swarm_kv", {"nodes": ["n2"], "op": "get", "key": f"chaos:k{i}"})
    assert not r[0].get("error") and r[0]["data_utf8"] == f"val-{i}", f"missing healed key chaos:k{i}: {r}"
print(f"  30% tc netem chaos test PASSED: converged digest={dig[0]['state_digest_hex']} live_keys={dig[1]['live_keys']} ae_repairs={dig[0]['anti_entropy_repairs']} blobs_recv={dig[1]['blobs_received']}")
proc.stdin.close()
proc.wait(timeout=5)
PY
    ip netns exec "${NS_N1}" tc qdisc del dev veth-sw-n1 root
fi

echo "[5/6] Verifying sandboxed filesystem & 4 KiB binary blob parity directly on disk..."
[[ "$(cat "${SANDBOX_N1}/state/beacon.bin")" == "SYNAPSE-MACHINE-SPEED" ]]
[[ "$(cat "${SANDBOX_N2}/state/beacon.bin")" == "SYNAPSE-MACHINE-SPEED" ]]
cmp -s "${SANDBOX_N1}/state/big.bin" "${SANDBOX_N2}/blobs/big.bin"
echo "  confirmed /state/beacon.bin AND bit-exact 4096B /blobs/big.bin on n2"

echo "[6/6] Verifying per-node native ${XDP_MODE}-mode XDP swarm counters..."
s1="$(ip netns exec "${NS_N1}" "${BIN}" v2-stats --pin-dir "${PIN_N1}")"
s2="$(ip netns exec "${NS_N2}" "${BIN}" v2-stats --pin-dir "${PIN_N2}")"
echo "  Node 1 stats: ${s1}"
echo "  Node 2 stats: ${s2}"
grep -q "err=0" <<<"${s1}" && grep -q "err=0" <<<"${s2}"
grep -Eq "xdp_fwd=[1-9]" <<<"${s1}"
grep -Eq "fib_fb=[1-9]" <<<"${s2}"
echo "ALL LLM-TO-XDP SWARM & MCP BRIDGE CHECKS PASSED (mode=${XDP_MODE})"
