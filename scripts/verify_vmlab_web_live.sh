#!/usr/bin/env bash
# End-to-end live verification of an ai_attacker XDP model on the isolated .vmlab-web
# 2-VM lab (10.99.42.10..17 source <-> 10.99.42.20 target Nginx+Flask):
#   1. Attaches syn4ps3 v2-serve (--mode driver --inline-enforce --policy-mask 0x02 --conf-threshold 224)
#   2. Runs 5 concurrent benign HTTP/2 IPs (.11..15) alongside live mixed-recon (.10)
#      and live single-port HTTPS fuzz (.16) attackers
#   3. Verifies 0 benign HTTP failures while both attackers are autonomously XDP_DROPped
#   4. Attaches syn4ps3 sys-serve --xdp-pin-dir and verifies closed-loop sys-quarantine -> XDP drop on .17
#   5. Verifies 60s V2_VERDICT_TTL_NS auto-recovery on .10 after attack stops
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODEL_PATH="${1:-${ROOT_DIR}/testdata/v2_ai_attacker_model.json}"
SYS_MODEL_PATH="${SYS_MODEL_PATH:-${ROOT_DIR}/testdata/v2_sys_model.json}"
CONF_THRESHOLD="${CONF_THRESHOLD:-224}"
EVAL_STRIDE="${EVAL_STRIDE:-4}"

VM_DIR="${VM_WEB_DIR:-${ROOT_DIR}/.vmlab-web}"
KEY_PATH="${VM_DIR}/id_ed25519"
SRC_PORT="${VM_WEB_SOURCE_SSH_PORT:-2231}"
TGT_PORT="${VM_WEB_TARGET_SSH_PORT:-2232}"
VM_USER="${VM_USER:-lab}"
TARGET_IP="${VM_TARGET_IP:-10.99.42.20}"

[[ -f "${MODEL_PATH}" ]] || { echo "error: model not found: ${MODEL_PATH}" >&2; exit 1; }
[[ -x "${ROOT_DIR}/bin/syn4ps3" ]] || { echo "error: bin/syn4ps3 not built; run make build" >&2; exit 1; }

SSH_OPTS=(
  -i "${KEY_PATH}"
  -o BatchMode=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=5
  -o LogLevel=ERROR
)

ssh_src() { ssh "${SSH_OPTS[@]}" -p "${SRC_PORT}" "${VM_USER}@127.0.0.1" "$@"; }
ssh_tgt() { ssh "${SSH_OPTS[@]}" -p "${TGT_PORT}" "${VM_USER}@127.0.0.1" "$@"; }
scp_src() { scp "${SSH_OPTS[@]}" -P "${SRC_PORT}" "$1" "${VM_USER}@127.0.0.1:$2"; }
scp_tgt() { scp "${SSH_OPTS[@]}" -P "${TGT_PORT}" "$1" "${VM_USER}@127.0.0.1:$2"; }

cleanup_target_daemons() {
  ssh_tgt "sudo bash -c '
    for pf in /tmp/sys_serve.pid /tmp/v2_serve.pid; do
      if [[ -f \"\$pf\" ]]; then kill -TERM \$(cat \"\$pf\") 2>/dev/null || true; rm -f \"\$pf\"; fi
    done
    sleep 0.5
    rm -rf /sys/fs/bpf/syn4ps3_v2 /sys/fs/bpf/syn4ps3_sys
  '" >/dev/null 2>&1 || true
}
trap cleanup_target_daemons EXIT

echo "[1/6] Deploying syn4ps3 + model (${MODEL_PATH}) to target and probe script to source..."
scp_tgt "${ROOT_DIR}/bin/syn4ps3" "/tmp/syn4ps3.new"
scp_tgt "${MODEL_PATH}" "/tmp/ai_model_xdp.json"
scp_tgt "${SYS_MODEL_PATH}" "/tmp/v2_sys_model.json"
scp_src "${ROOT_DIR}/scripts/https_single_port_probe.py" "/tmp/https_single_port_probe.py"

ssh_tgt "sudo install -m 0755 /tmp/syn4ps3.new /usr/local/bin/syn4ps3 && rm -f /tmp/syn4ps3.new"
ssh_src "sudo bash -c 'for ip in 10.99.42.11 10.99.42.12 10.99.42.13 10.99.42.14 10.99.42.15 10.99.42.16 10.99.42.17; do ip addr replace \"\${ip}/24\" dev eth-lab; done'"

echo "[2/6] Attaching syn4ps3 v2-serve on target:eth-lab (inline-enforce, policy=0x02, stride=${EVAL_STRIDE}, conf_th=${CONF_THRESHOLD})..."
ssh_tgt "sudo bash -s" <<REMOTE_V2
set -euo pipefail
mountpoint -q /sys/fs/bpf || mount -t bpf bpffs /sys/fs/bpf
pkill -f "syn4ps3 v2-serve" 2>/dev/null || true
pkill -f "syn4ps3 sys-serve" 2>/dev/null || true
sleep 0.4
rm -rf /sys/fs/bpf/syn4ps3_v2 /sys/fs/bpf/syn4ps3_sys
/usr/local/bin/syn4ps3 keygen --out /tmp/v2.key --force >/dev/null
nohup /usr/local/bin/syn4ps3 v2-serve \
  --iface eth-lab --mode driver \
  --model0 /tmp/ai_model_xdp.json \
  --inline-enforce --policy-mask 0x02 \
  --eval-stride ${EVAL_STRIDE} --conf-threshold ${CONF_THRESHOLD} \
  --auth-key-file /tmp/v2.key \
  --pin-dir /sys/fs/bpf/syn4ps3_v2 \
  --metrics-listen 127.0.0.1:9108 >/tmp/v2_serve.log 2>&1 &
echo \$! > /tmp/v2_serve.pid
for _ in \$(seq 1 50); do
  [[ -e /sys/fs/bpf/syn4ps3_v2/v2_flow_map ]] && break
  if ! kill -0 \$(cat /tmp/v2_serve.pid) 2>/dev/null; then
    echo "error: v2-serve exited early:" >&2
    cat /tmp/v2_serve.log >&2
    exit 1
  fi
  sleep 0.2
done
[[ -e /sys/fs/bpf/syn4ps3_v2/v2_flow_map ]]
head -n 3 /tmp/v2_serve.log
REMOTE_V2

echo "[3/6] Running 5 concurrent benign HTTP/2 IPs (.11..15) + live attackers (.10 mixed_recon, .16 single-port HTTPS fuzz)..."
ssh_src "python3 - <<'PYTEST'
import concurrent.futures, subprocess, sys, time

def run_benign_verified(src_ip, duration_s=24.0):
    deadline = time.monotonic() + duration_s
    ok = fail = 0
    while time.monotonic() < deadline:
        rc = subprocess.run(
            [
                'curl', '-ksSf', '--http2', '--interface', src_ip,
                '--connect-timeout', '3', '--max-time', '6',
                '-o', '/dev/null', 'https://10.99.42.20/',
                '-o', '/dev/null', 'https://10.99.42.20/static/app.css',
                '-o', '/dev/null', 'https://10.99.42.20/api/v1/items?limit=10',
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if rc.returncode == 0:
            ok += 1
        else:
            fail += 1
        time.sleep(0.25)
    return src_ip, ok, fail

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    ben_futs = [pool.submit(run_benign_verified, f'10.99.42.{x}', 24.0) for x in (11, 12, 13, 14, 15)]
    time.sleep(2.0)
    atk1 = pool.submit(
        subprocess.run,
        ['python3', '/tmp/https_single_port_probe.py', '--src', '10.99.42.10', '--target', '10.99.42.20', '--mode', 'mixed_recon_web', '--duration', '10'],
        capture_output=True, text=True,
    )
    atk2 = pool.submit(
        subprocess.run,
        ['python3', '/tmp/https_single_port_probe.py', '--src', '10.99.42.16', '--target', '10.99.42.20', '--mode', 'https_dir_fuzz', '--duration', '16'],
        capture_output=True, text=True,
    )
    print('  ATK1 (.10 mixed_recon_web):', atk1.result().stdout.strip())
    print('  ATK2 (.16 https_dir_fuzz) :', atk2.result().stdout.strip())
    total_fail = 0
    for f in ben_futs:
        ip, ok, fail = f.result()
        total_fail += fail
        print(f'  BENIGN {ip}: batches_ok={ok} batches_fail={fail}')
    if total_fail != 0:
        print(f'ERROR: benign traffic suffered {total_fail} failed batches!', file=sys.stderr)
        sys.exit(1)
PYTEST"

echo "[4/6] Auditing live XDP v2_flow_map + confirming active XDP_DROP on .10 and .16..."
ssh_tgt "sudo /usr/local/bin/syn4ps3 v2-flows --pin-dir /sys/fs/bpf/syn4ps3_v2"
ssh_tgt "curl -fsS http://127.0.0.1:9108/metrics | grep -E '^syn4ps3_v2_(inline_|flow_packets|tail_calls|err)'"

ssh_src "if curl -ksSf --interface 10.99.42.10 --connect-timeout 2 --max-time 3 https://${TARGET_IP}/healthz >/dev/null 2>&1; then echo 'ERROR: 10.99.42.10 was NOT blocked by XDP!' >&2; exit 1; else echo '  CONFIRMED: 10.99.42.10 actively XDP_DROPped'; fi"
ssh_src "if curl -ksSf --interface 10.99.42.16 --connect-timeout 2 --max-time 3 https://${TARGET_IP}/healthz >/dev/null 2>&1; then echo 'ERROR: 10.99.42.16 (single-port HTTPS fuzz) was NOT blocked by XDP!' >&2; exit 1; else echo '  CONFIRMED: 10.99.42.16 (single-port HTTPS fuzz) actively XDP_DROPped'; fi"

echo "[5/6] Verifying Layer 2 closed-loop sys-serve --xdp-pin-dir quarantine on .17..."
ssh_tgt "sudo bash -s" <<'REMOTE_SYS'
set -euo pipefail
nohup /usr/local/bin/syn4ps3 sys-serve \
  --weights /tmp/v2_sys_model.json \
  --enforce audit --no-lsm \
  --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2 \
  --quarantine-ttl 20s \
  --pin-dir /sys/fs/bpf/syn4ps3_sys \
  --metrics-listen 127.0.0.1:9110 >/tmp/sys_serve.log 2>&1 &
echo $! > /tmp/sys_serve.pid
for _ in $(seq 1 50); do
  [[ -e /sys/fs/bpf/syn4ps3_sys/sys_stats_map ]] && break
  if ! kill -0 $(cat /tmp/sys_serve.pid) 2>/dev/null; then
    echo "error: sys-serve exited early:" >&2
    cat /tmp/sys_serve.log >&2
    exit 1
  fi
  sleep 0.2
done
[[ -e /sys/fs/bpf/syn4ps3_sys/sys_stats_map ]]
head -n 3 /tmp/sys_serve.log
/usr/local/bin/syn4ps3 sys-quarantine --add 10.99.42.17 --target both --ttl 20s \
  --sys-pin-dir /sys/fs/bpf/syn4ps3_sys --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2
/usr/local/bin/syn4ps3 sys-quarantine --list \
  --sys-pin-dir /sys/fs/bpf/syn4ps3_sys --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2
REMOTE_SYS

ssh_src "if curl -ksSf --interface 10.99.42.17 --connect-timeout 2 --max-time 3 https://${TARGET_IP}/healthz >/dev/null 2>&1; then echo 'ERROR: sys-quarantined 10.99.42.17 was NOT blocked by XDP!' >&2; exit 1; else echo '  CONFIRMED: sys-quarantined 10.99.42.17 actively XDP_DROPped'; fi"

ssh_tgt "sudo /usr/local/bin/syn4ps3 sys-quarantine --remove 10.99.42.17 --target both --sys-pin-dir /sys/fs/bpf/syn4ps3_sys --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2"
ssh_src "curl -ksSf --interface 10.99.42.17 --connect-timeout 3 --max-time 5 https://${TARGET_IP}/healthz && echo '  -> CONFIRMED: 10.99.42.17 restored immediately after sys-quarantine --remove'"

echo "[6/6] Waiting 62s with .10 silent to verify 60s V2_VERDICT_TTL_NS auto-recovery..."
sleep 62
ssh_src "curl -ksSf --interface 10.99.42.10 --connect-timeout 3 --max-time 5 https://${TARGET_IP}/healthz && echo '  -> CONFIRMED: 10.99.42.10 auto-recovered after 60s XDP verdict TTL'"
ssh_tgt "sudo /usr/local/bin/syn4ps3 sys-stats --pin-dir /sys/fs/bpf/syn4ps3_sys"
echo "ALL LIVE DUAL-IP XDP + SYS-SERVE CLOSED-LOOP + TTL CHECKS PASSED."
