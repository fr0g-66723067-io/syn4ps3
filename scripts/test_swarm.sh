#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_swarm.sh must be run as root (e.g. sudo ./scripts/test_swarm.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
BR="br-syn-sw"
NS_COORD="syn-sw-coord"
NS_N1="syn-sw-n1"
NS_N2="syn-sw-n2"
IP_COORD="10.99.5.1"
IP_N1="10.99.5.2"
IP_N2="10.99.5.3"
AUTH_KEY="000102030405060708090a0b0c0d0e0f"
BPFFS_MNT="/run/syn4ps3-swarm-bpffs-$$"
PIN_N1="${BPFFS_MNT}/n1"
PIN_N2="${BPFFS_MNT}/n2"
SANDBOX_N1="$(mktemp -d /tmp/syn4ps3-sw-n1.XXXXXX)"
SANDBOX_N2="$(mktemp -d /tmp/syn4ps3-sw-n2.XXXXXX)"
LOG_N1="$(mktemp /tmp/syn4ps3-sw-n1.XXXXXX.log)"
LOG_N2="$(mktemp /tmp/syn4ps3-sw-n2.XXXXXX.log)"
PID_N1=""
PID_N2=""

if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

cleanup() {
    local rc=$?
    for pid in "${PID_N1}" "${PID_N2}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${PIN_N1}" "${PIN_N2}" "${SANDBOX_N1}" "${SANDBOX_N2}" 2>/dev/null || true
    if mountpoint -q "${BPFFS_MNT}" 2>/dev/null; then
        umount "${BPFFS_MNT}" 2>/dev/null || true
    fi
    rmdir "${BPFFS_MNT}" 2>/dev/null || true
    ip netns del "${NS_COORD}" 2>/dev/null || true
    ip netns del "${NS_N1}" 2>/dev/null || true
    ip netns del "${NS_N2}" 2>/dev/null || true
    ip link del "${BR}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- node 1 log ---" >&2; cat "${LOG_N1}" >&2 || true
        echo "--- node 2 log ---" >&2; cat "${LOG_N2}" >&2 || true
    fi
    rm -f "${LOG_N1}" "${LOG_N2}"
    exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${BPFFS_MNT}"
mount -t bpf bpffs "${BPFFS_MNT}"

for ns in "${NS_COORD}" "${NS_N1}" "${NS_N2}"; do
    ip netns del "${ns}" 2>/dev/null || true
done

ip link del "${BR}" 2>/dev/null || true

echo "[1/5] Creating 3-namespace L2 swarm fabric (${NS_COORD} <-> ${BR} <-> ${NS_N1}, ${NS_N2})..."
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

ip netns exec "${NS_COORD}" ping -c 1 -W 2 "${IP_N1}" >/dev/null
ip netns exec "${NS_COORD}" ping -c 1 -W 2 "${IP_N2}" >/dev/null

echo "[2/5] Starting XDP swarm worker nodes (n1, n2) with binary SYNK peer mesh & sandboxed actuators..."
ip netns exec "${NS_N1}" "${BIN}" swarm-node \
    --id n1 --iface veth-sw-n1 --mode generic \
    --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
    --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --root "${SANDBOX_N1}" \
    --auth-key "${AUTH_KEY}" \
    --sync-listen "${IP_N1}:9997" \
    --peers "n2=${IP_N2}:9997" \
    --pin-dir "${PIN_N1}" >"${LOG_N1}" 2>&1 &
PID_N1=$!

ip netns exec "${NS_N2}" "${BIN}" swarm-node \
    --id n2 --iface veth-sw-n2 --mode generic \
    --swarm-model "${ROOT_DIR}/testdata/v2_swarm_model.json" \
    --infer-model "${ROOT_DIR}/testdata/v2_weights_0.json" \
    --root "${SANDBOX_N2}" \
    --auth-key "${AUTH_KEY}" \
    --sync-listen "${IP_N2}:9997" \
    --peers "n1=${IP_N1}:9997" \
    --pin-dir "${PIN_N2}" >"${LOG_N2}" 2>&1 &
PID_N2=$!

for _ in $(seq 1 60); do
    [[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] && break
    sleep 0.05
done
[[ -e "${PIN_N1}/v2_swarm_rb" && -e "${PIN_N2}/v2_swarm_rb" ]] || { echo "error: swarm nodes failed to initialize" >&2; exit 1; }

echo "[3/5] Driving live MCP JSON-RPC 2.0 LLM bridge (syn4ps3 mcp-serve) across the 2-node XDP swarm..."
ip netns exec "${NS_COORD}" python3 - "${BIN}" "${IP_N1}:9998" "${IP_N2}:9998" "${AUTH_KEY}" <<'PY'
import json, subprocess, sys, time

bin_path, n1_addr, n2_addr, auth_key = sys.argv[1:5]
proc = subprocess.Popen(
    [bin_path, "mcp-serve", "--nodes", f"n1={n1_addr},n2={n2_addr}", "--auth-key", auth_key],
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
    "swarm_plugin_exec", "swarm_lock", "swarm_plugin_telemetry", "swarm_adapt"
}
assert expected_tools <= tool_names, f"missing tools: {expected_tools - tool_names}"
print(f"  MCP initialized: {len(tools)} XDP swarm tools advertised")

pings = call_tool(3, "swarm_ping", {})
assert len(pings) == 2 and all(p["ok"] for p in pings), f"ping failed: {pings}"
print(f"  swarm_ping: n1={pings[0]['rtt_us']}us n2={pings[1]['rtt_us']}us")

# Parallel binary latent FS write across BOTH swarm nodes
wr = call_tool(4, "swarm_fs_op", {"op": "write", "path": "state/beacon.bin", "content": "SYNAPSE-MACHINE-SPEED"})
assert len(wr) == 2
for r in wr:
    assert r["xdp_action_name"] == "fs_write" and r["xdp_dispatched"] and r["xdp_ack_verified"] and r["actuator_status"] == 0, f"fs_write failed: {r}"
print(f"  swarm_fs_op(write): n1(xdp={wr[0]['xdp_rtt_us']}us total={wr[0]['total_rtt_us']}us conf={wr[0]['xdp_confidence']}/255) n2(xdp={wr[1]['xdp_rtt_us']}us total={wr[1]['total_rtt_us']}us)")

# Parallel FS read + list + traversal block
rd = call_tool(5, "swarm_fs_op", {"op": "read", "path": "state/beacon.bin"})
assert all(r["data_utf8"] == "SYNAPSE-MACHINE-SPEED" for r in rd), f"fs_read mismatch: {rd}"
ls = call_tool(6, "swarm_fs_op", {"op": "list", "path": "state"})
assert all("beacon.bin" in r["data_utf8"] for r in ls), f"fs_list mismatch: {ls}"
esc = call_tool(7, "swarm_fs_op", {"nodes": ["n1"], "op": "read", "path": "../../etc/passwd"})
assert esc[0]["actuator_status"] == 1, f"expected sandbox block (status=1), got {esc}"
print(f"  swarm_fs_op(read+list+traversal): content verified, traversal blocked (status=1)")

# --- Track 3: Peer-to-peer binary SYNK KV replication + distributed quorum locking ---
kvp = call_tool(8, "swarm_kv", {"nodes": ["n1"], "op": "put", "key": "swarm_epoch", "value": "epoch-77"})
assert kvp[0]["xdp_action_name"] == "kv_state" and kvp[0]["xdp_ack_verified"] and kvp[0]["actuator_status"] == 0
time.sleep(0.05)
# Read ONLY from n2 — proves binary SYNK replication converged n1 -> n2 over UDP :9997!
kvg = call_tool(9, "swarm_kv", {"nodes": ["n2"], "op": "get", "key": "swarm_epoch"})
assert kvg[0]["data_utf8"] == "epoch-77", f"replicated KV get on n2 failed: {kvg}"
dig = call_tool(90, "swarm_kv", {"op": "digest"})
assert dig[0]["state_digest_hex"] == dig[1]["state_digest_hex"] and dig[0]["live_keys"] == 1 and dig[0]["peer_count"] == 1, f"digest mismatch: {dig}"
print(f"  SYNK binary KV replication (n1->n2): converged digest={dig[0]['state_digest_hex']} keys={dig[0]['live_keys']} sync_sent={dig[0]['sync_sent']} sync_applied={dig[1]['sync_applied']}")

# Distributed quorum lease locking: n1 acquires -> n2 denied (BUSY) -> n1 releases -> n2 acquires with higher token!
lk1 = call_tool(91, "swarm_lock", {"nodes": ["n1"], "op": "acquire", "lock": "deploy-slot", "ttl_ms": 5000})
assert lk1[0]["acquired"] is True and lk1[0]["holder"] == "n1" and lk1[0]["token"] >= 1, f"n1 lock acquire failed: {lk1}"
tok1 = lk1[0]["token"]
lk2 = call_tool(92, "swarm_lock", {"nodes": ["n2"], "op": "acquire", "lock": "deploy-slot", "ttl_ms": 5000})
assert lk2[0]["acquired"] is False and lk2[0]["status"] == 5 and lk2[0]["holder"] == "n1" and lk2[0]["token"] == tok1, f"n2 should be denied BUSY: {lk2}"
rel1 = call_tool(93, "swarm_lock", {"nodes": ["n1"], "op": "release", "lock": "deploy-slot", "token": tok1})
assert rel1[0]["status"] == 0 and rel1[0]["held"] is False, f"n1 lock release failed: {rel1}"
time.sleep(0.05)
lk3 = call_tool(94, "swarm_lock", {"nodes": ["n2"], "op": "acquire", "lock": "deploy-slot", "ttl_ms": 5000})
assert lk3[0]["acquired"] is True and lk3[0]["holder"] == "n2" and lk3[0]["token"] > tok1, f"n2 re-acquire failed: {lk3}"
call_tool(95, "swarm_lock", {"nodes": ["n2"], "op": "release", "lock": "deploy-slot", "token": lk3[0]["token"]})
print(f"  SYNK distributed lock: n1 acquired (token={tok1}), n2 denied BUSY, n1 released, n2 acquired (token={lk3[0]['token']})")

# Replicated tombstone delete n2 -> n1
call_tool(96, "swarm_kv", {"nodes": ["n2"], "op": "del", "key": "swarm_epoch"})
time.sleep(0.05)
kv_del_chk = call_tool(97, "swarm_kv", {"nodes": ["n1"], "op": "get", "key": "swarm_epoch"})
assert kv_del_chk[0]["actuator_status"] == 2, f"expected NotFound(2) after replicated delete, got {kv_del_chk}"

met = call_tool(10, "swarm_sys_metrics", {})
assert all(r["xdp_action_name"] == "sys_metrics" and len(r["state_vec"]) == 64 for r in met)
rel = call_tool(11, "swarm_latent_relay", {"source_node": "n1", "target_node": "n2", "source_action": "sys_metrics", "target_model": 1})
assert rel["source_node"] == "n1" and rel["target_node"] == "n2" and len(rel["latent_vec"]) == 64
print(f"  swarm_latent_relay(n1->n2): pred={rel['target_pred']}({rel['target_class']}) conf={rel['target_conf']}/255 rtt={rel['relay_rtt_us']}us")

# --- Dynamic Hot-Pluggable eBPF Kernel Module Lifecycle + Track 2 Autonomous Adaptation ---
# 1. Unplugged slot 0 gracefully returns loaded=False with SipHash-2-4 verified XDP reply MAC
empty = call_tool(12, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 0, "payload": "hello"})
assert empty[0]["loaded"] is False and empty[0]["ack_verified"] is True, f"expected slot 0 unloaded + signed, got {empty}"
print(f"  plugin slot 0 before load: loaded=False ack_verified=True (rtt={empty[0]['rtt_us']}us)")

# 2. Load mod_entropy_probe into slot 0 with autonomous adaptation (adapt_thresh=2, adapt_step=20)
ld0 = call_tool(13, "swarm_plugin_load", {"slot": 0, "module": "mod_entropy_probe", "adapt_thresh": 2, "adapt_step": 20})
assert all(r["actuator_status"] == 0 and "loaded:0:mod_entropy_probe" in r["data_utf8"] for r in ld0), f"load slot 0 failed: {ld0}"

low_ent = call_tool(14, "swarm_plugin_exec", {"slot": 0, "payload": "A" * 64})
high_bytes = bytes((i * 73 + 19) & 0xFF for i in range(64)).hex()
high_ent1 = call_tool(15, "swarm_plugin_exec", {"slot": 0, "payload_hex": high_bytes})
high_ent2 = call_tool(150, "swarm_plugin_exec", {"slot": 0, "payload_hex": high_bytes})
assert all(r["loaded"] and r["ack_verified"] and r["fields"]["high_entropy"] is False and r["fields"]["adapt_triggered"] is False for r in low_ent), f"low_ent: {low_ent}"
assert all(r["loaded"] and r["ack_verified"] and r["fields"]["high_entropy"] is True and r["fields"]["adapt_triggered"] is False for r in high_ent1), f"high_ent1: {high_ent1}"
assert all(r["loaded"] and r["ack_verified"] and r["fields"]["high_entropy"] is True and r["fields"]["adapt_triggered"] is True for r in high_ent2), f"high_ent2 expected in-kernel adapt trigger: {high_ent2}"

tel = call_tool(151, "swarm_plugin_telemetry", {"nodes": ["n1"]})
assert tel[0]["conf_threshold"] == 80 and tel[0]["slots"][0]["hits"] == 3 and tel[0]["slots"][0]["anomaly_hits"] == 2 and tel[0]["slots"][0]["adapt_events"] == 1, f"unexpected telemetry: {tel}"
print(f"  autonomous kernel adaptation: mod_entropy_probe triggered conf_threshold 60->80 in XDP (hits=3 anomalies=2 adapt_events=1)")

# 3. Closed-loop lock-coordinated atomic double-buffered online micro-update (n1) + KV audit replication to n2
adp = call_tool(152, "swarm_adapt", {"nodes": ["n1"], "mode": "apply", "target_class": 6, "bias_delta": 8, "conf_step": 12})
assert adp[0]["status"] == 0 and adp[0]["active_slot"] == 1 and adp[0]["conf_threshold"] == 92 and adp[0]["micro_updates"] == 1 and adp[0]["fencing_token"] > 0, f"adapt apply failed: {adp}"
time.sleep(0.05)
audit_n2 = call_tool(153, "swarm_kv", {"nodes": ["n2"], "op": "get", "key": "adapt:last:n1"})
assert audit_n2[0]["actuator_status"] == 0 and "slot=1,conf=92,updates=1" in audit_n2[0]["data_utf8"], f"adapt audit not replicated to n2: {audit_n2}"
print(f"  coordinated online micro-update: active_slot 0->1 conf 80->92 token={adp[0]['fencing_token']} audit_replicated_to_n2='{audit_n2[0]['data_utf8']}'")

# 3. Dynamically load mod_pattern_guard (ad-hoc DPI for \x7fELF signature) into slot 1 on n1
ld1 = call_tool(16, "swarm_plugin_load", {"nodes": ["n1"], "slot": 1, "module": "mod_pattern_guard", "param0": 0x7f454c46, "param1": 0})
assert ld1[0]["actuator_status"] == 0
pat_miss = call_tool(17, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 1, "payload": "normal-benign-traffic-payload"})
elf_hex = ("00" * 12) + "7f454c46" + ("11" * 16)
pat_hit = call_tool(18, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 1, "payload_hex": elf_hex})
assert pat_miss[0]["fields"]["matched"] is False and pat_hit[0]["fields"]["matched"] is True and pat_hit[0]["fields"]["first_offset"] == 12
print(f"  mod_pattern_guard(slot 1): benign=False, ELF_header=True@offset=12 (rtt={pat_hit[0]['rtt_us']}us)")

# 4. Dynamically load mod_xor_cipher (key=0x5A) into slot 2 on n2 and verify bit-exact transform + FNV-1a 64
ld2 = call_tool(19, "swarm_plugin_load", {"nodes": ["n2"], "slot": 2, "module": "mod_xor_cipher", "param0": 0x5A})
assert ld2[0]["actuator_status"] == 0
src_msg = b"SYN4PS3-XDP-XOR"
xr = call_tool(20, "swarm_plugin_exec", {"nodes": ["n2"], "slot": 2, "payload": src_msg.decode()})
want_xor = bytes(b ^ 0x5A for b in src_msg)
fnv = 14695981039346656037
for b in want_xor:
    fnv = ((fnv ^ b) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
assert xr[0]["fields"]["transformed_hex"] == want_xor.hex() and xr[0]["fields"]["fnv64_hex"] == f"{fnv:016x}", f"xor mismatch: {xr}"
print(f"  mod_xor_cipher(slot 2): bit-exact XOR + FNV64={xr[0]['fields']['fnv64_hex']} (rtt={xr[0]['rtt_us']}us)")

# 5. Live hot-swap slot 0 -> mod_latency_beacon, execute, then dynamically unload slot 0!
ld_swap = call_tool(21, "swarm_plugin_load", {"nodes": ["n1"], "slot": 0, "module": "mod_latency_beacon"})
assert ld_swap[0]["actuator_status"] == 0
bcn = call_tool(22, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 0, "payload": ""})
assert bcn[0]["plugin_name"] == "mod_latency_beacon" and bcn[0]["fields"]["ktime_ns"] > 0 and bcn[0]["fields"]["hits"] == 1
print(f"  hot-swapped slot 0 -> mod_latency_beacon: cpu={bcn[0]['fields']['cpu_id']} hits={bcn[0]['fields']['hits']} (rtt={bcn[0]['rtt_us']}us)")

unld = call_tool(23, "swarm_plugin_unload", {"nodes": ["n1"], "slot": 0})
assert unld[0]["actuator_status"] == 0
after_unld = call_tool(24, "swarm_plugin_exec", {"nodes": ["n1"], "slot": 0, "payload": "x"})
assert after_unld[0]["loaded"] is False
print(f"  swarm_plugin_unload(slot 0): cleanly unplugged (loaded=False)")

proc.stdin.close()
proc.wait(timeout=5)
PY

echo "[4/5] Verifying sandboxed filesystem side effects directly on disk for both worker nodes..."
[[ "$(cat "${SANDBOX_N1}/state/beacon.bin")" == "SYNAPSE-MACHINE-SPEED" ]]
[[ "$(cat "${SANDBOX_N2}/state/beacon.bin")" == "SYNAPSE-MACHINE-SPEED" ]]
echo "  confirmed /state/beacon.bin written atomically in both n1 and n2 sandboxes"

echo "[5/5] Verifying per-node XDP swarm counters..."
s1="$(ip netns exec "${NS_N1}" "${BIN}" v2-stats --pin-dir "${PIN_N1}")"
s2="$(ip netns exec "${NS_N2}" "${BIN}" v2-stats --pin-dir "${PIN_N2}")"
echo "  Node 1 stats: ${s1}"
echo "  Node 2 stats: ${s2}"
grep -q "err=0" <<<"${s1}" && grep -q "err=0" <<<"${s2}"
echo "ALL LLM-TO-XDP SWARM & MCP BRIDGE CHECKS PASSED"
