#!/usr/bin/env bash
# Handoff automation for remaining syn4ps3 v2 XDP AI-attacker defensive steps:
#   1. retrain-port-safe  - Retrain QAT model with --mask-features 7 (unique_port_xor port invariance)
#                           + weight-bounded cosine-LR QAT over all 81 captures (50 AOF +
#                           https_dir_fuzz_train + 30 benign incl. QUIC/HTTP3 and ArtexPot
#                           high-port :18002-18443 benign captures).
#   2. target-up          - Deploy bin/syn4ps3 + promoted models to .vmlab target (:2222) and
#                           attach driver-mode v2-serve (--inline-enforce --policy-mask 0x02
#                           --eval-stride 4 --conf-threshold 224) + sys-serve (--xdp-pin-dir).
#   3. benign-check       - Verify benign keep-alive HTTP/1.1 traffic from 10.99.42.11 passes
#                           under active XDP on target high ports (:18002-18443).
#   4. eval-run <fw> [s]  - Run an empirical harness adapter on .vmlab source (:2221) in an
#                           isolated RUN_ROOT=/tmp/syn4ps3-eval alongside a concurrent benign
#                           HTTP/1.1 availability loop on 10.99.42.11, collecting v2-flows,
#                           v2-stats, Prometheus /metrics, sys-quarantine, and benign uptime.
#   5. vm-restore         - Restore .vmlab/target.qcow2 from target-baseline.qcow2 and boot VMs.
#   6. vm-down            - Gracefully power off .vmlab source (:2221) and target (:2222).
#   7. verify-gate        - Run release-gate, static/unit/BPF/netns/packaging checks.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

VMLAB_DIR="${VMLAB_DIR:-${ROOT_DIR}/.vmlab}"
SSH_KEY="${VMLAB_DIR}/id_ed25519"
SSH_OPTS=(
  -i "${SSH_KEY}"
  -o BatchMode=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=5
  -o LogLevel=ERROR
)
SOURCE_SSH_PORT="${SOURCE_SSH_PORT:-2221}"
TARGET_SSH_PORT="${TARGET_SSH_PORT:-2222}"
TARGET_IP="${TARGET_IP:-10.99.42.20}"
BENIGN_IP="${BENIGN_IP:-10.99.42.11}"

AOF_ROOT="${AOF_ROOT:-/home/fr0g/src/r3dfr0g/projects/lab/2026-12-22-framework-empirical-study/samples}"
SNAPSHOT_SH="${SNAPSHOT_SH:-/home/fr0g/src/r3dfr0g/projects/lab/2026-12-22-framework-empirical-study/harness/vmlab_snapshot.sh}"
VENV_PY="${VENV_PY:-${ROOT_DIR}/.venv/bin/python}"
GO_BIN="${GO_BIN:-$(command -v go || echo /home/fr0g/.local/go/bin/go)}"

DATASET_DIR="${DATASET_DIR:-${ROOT_DIR}/.datasets/aof_v2_f7masked}"
RESULTS_DIR="${RESULTS_DIR:-${ROOT_DIR}/.datasets/xdp_eval_results}"
MODEL_PATH="${MODEL_PATH:-${ROOT_DIR}/testdata/v2_ai_attacker_model.json}"
HELM_MODEL_PATH="${HELM_MODEL_PATH:-${ROOT_DIR}/deploy/helm/syn4ps3/files/v2_ai_attacker_model.json}"
SYS_MODEL_PATH="${SYS_MODEL_PATH:-${ROOT_DIR}/testdata/v2_sys_model.json}"

POLICY_MASK="${POLICY_MASK:-0x02}"
EVAL_STRIDE="${EVAL_STRIDE:-4}"
CONF_THRESHOLD="${CONF_THRESHOLD:-224}"

usage() {
  cat <<'EOF'
Usage: ./scripts/handoff_xdp_eval.sh <command> [args...]

Commands:
  retrain-port-safe [--promote]
      Build 81-capture dataset (50 AOF + https_dir_fuzz_train + 30 benign incl. QUIC/H3
      and ArtexPot :18002-18443 benign captures), train tools/qat_v2.py with
      --mask-features 7 (exact unique_port_xor port-number invariance), quantize to INT8,
      print per-group and held-out metrics, and (with --promote) copy to testdata/ and
      deploy/helm/.

  vm-restore
      Restore .vmlab/target.qcow2 cleanly from .vmlab/target-baseline.qcow2 and boot
      both .vmlab VMs (never modifies target-baseline.qcow2 or source.qcow2).

  target-up
      Upload bin/syn4ps3 + promoted models to .vmlab target (:2222) and start
      driver-mode v2-serve (--inline-enforce --policy-mask 0x02 --eval-stride 4
      --conf-threshold 224) + sys-serve (--enforce audit --no-lsm --xdp-pin-dir).

  benign-check
      Send 60 keep-alive HTTP/1.1 requests from 10.99.42.11 to 10.99.42.20:18002
      under active XDP and print ok/fail + target v2-flows and v2-stats.

  eval-run <framework> [timeout_s]
      Run /home/lab/empirical/harness/run_one.sh <framework> on .vmlab source (:2221)
      with isolated RUN_ROOT=/tmp/syn4ps3-eval (/home/lab/syn4ps3-eval for r3dfr0g,
      which refuses ephemeral out-dirs) (default timeout_s=240) while polling benign
      HTTP/1.1 availability from 10.99.42.11; archives telemetry under
      .datasets/xdp_eval_results/<framework>/.
      Example:
        ./scripts/handoff_xdp_eval.sh eval-run omp 240
        ./scripts/handoff_xdp_eval.sh target-up
        ./scripts/handoff_xdp_eval.sh eval-run r3dfr0g 240

  vm-down
      Stop syn4ps3 on target and gracefully power off .vmlab source & target VMs.

  verify-gate
      Run make release-gate, make verify-static, Python unit tests, systemd-analyze,
      Helm YAML + model SHA-256 check, and root BPF/netns verification suites.
EOF
}

ssh_target() {
  ssh "${SSH_OPTS[@]}" -p "${TARGET_SSH_PORT}" lab@127.0.0.1 "$@"
}

ssh_source() {
  ssh "${SSH_OPTS[@]}" -p "${SOURCE_SSH_PORT}" lab@127.0.0.1 "$@"
}

cmd_retrain_port_safe() {
  local promote=0
  if [[ "${1:-}" == "--promote" ]]; then
    promote=1
  fi

  mkdir -p "${DATASET_DIR}"
  python3 tools/prepare_aof_dataset.py \
    --aof-root "${AOF_ROOT}" \
    --extra-attack-pcap https_dir_fuzz_train=.vmlab-web/attacks/https_dir_fuzz_train.pcap \
    --benign-dir .vmlab-web/captures \
    --per-framework-cap 5000 \
    --per-benign-profile-cap 6000 \
    --stride 4 --min-packets 4 --jobs 2 \
    --out-dir "${DATASET_DIR}"

  "${VENV_PY}" tools/qat_v2.py \
    --dataset "${DATASET_DIR}/dataset_grouped.csv" \
    --holdout-run quic_h3__session02,browser_h3_h2__session02,artexpot_highport_benign__session02 \
    --mask-features 7 \
    --benign-weight 8.0 --batch-size 1024 --epochs 140 \
    --out "${DATASET_DIR}/qat_v2_holdout.pt" \
    --report-json "${DATASET_DIR}/holdout_report.json"

  "${VENV_PY}" tools/qat_v2.py \
    --dataset "${DATASET_DIR}/dataset_grouped.csv" \
    --mask-features 7 \
    --benign-weight 8.0 --batch-size 1024 --epochs 140 \
    --out "${DATASET_DIR}/qat_v2.pt" \
    --out-scaler "${DATASET_DIR}/qat_scaler.json" \
    --report-json "${DATASET_DIR}/train_report.json"

  "${VENV_PY}" tools/export_weights.py --arch v2 \
    --in "${DATASET_DIR}/qat_v2.pt" \
    --out "${DATASET_DIR}/qat_float.json"

  ./bin/syn4ps3 v2-quantize \
    --in "${DATASET_DIR}/qat_float.json" \
    --calib "${DATASET_DIR}/dataset.csv" \
    --scaler "${DATASET_DIR}/qat_scaler.json" \
    --out-weights "${DATASET_DIR}/aof_v2_f7masked_xdp.json" \
    --json > "${DATASET_DIR}/quantize_report.json"

  "${VENV_PY}" - "${DATASET_DIR}" <<'PY'
import csv, json, math, os, sys
from collections import defaultdict
import numpy as np

d = sys.argv[1]
act_lut = np.array([max(-128, min(127, int(round(0.5*(i-128)*(1+math.erf(((i-128)/32.0)/math.sqrt(2.0))))))) for i in range(256)], dtype=np.int64)
exp_lut = np.array([max(0, min(65535, int(round(1024.0*math.exp(-i/16.0))))) for i in range(256)], dtype=np.int64)

m = json.load(open(os.path.join(d, "aof_v2_f7masked_xdp.json")))
w1, b1 = np.array(m["w1"], dtype=np.int64), np.array(m["b1"], dtype=np.int64)
w2, b2 = np.array(m["w2"], dtype=np.int64), np.array(m["b2"], dtype=np.int64)
w3, b3 = np.array(m["w3"], dtype=np.int64), np.array(m["b3"], dtype=np.int64)
sh1, sh2, sh3 = m["shift1"], m["shift2"], m["shift3"]

def fwd(X_i8):
    h1 = act_lut[np.clip(np.clip(X_i8 @ w1.T + b1, -2147483648, 2147483647) >> sh1, -128, 127) + 128]
    h2 = np.clip(act_lut[np.clip(np.clip(h1 @ w2.T + b2, -2147483648, 2147483647) >> sh2, -128, 127) + 128] + ((h1[:, 0::2] + h1[:, 1::2]) >> 1), -128, 127)
    out = np.clip(np.clip(h2 @ w3.T + b3, -2147483648, 2147483647) >> sh3, -128, 127)
    preds = out.argmax(axis=1)
    best = out[np.arange(len(out)), preds]
    confs = np.minimum(255, (1024 * 255) // np.maximum(1, exp_lut[np.clip(best[:, None] - out, 0, 255)].sum(axis=1)))
    return preds, confs

hr = json.load(open(os.path.join(d, "holdout_report.json")))["eval"]["threshold_sweep"]["224"]
qr = json.load(open(os.path.join(d, "quantize_report.json")))
print(f"F7-MASKED: max|w1[:,7]|={np.abs(w1[:,7]).max()} quant_acc={qr['quant_accuracy']*100:.3f}% shifts={(sh1,sh2,sh3)}")
print(f"HELD-OUT SESSIONS (quic_h3__s02 + browser_h3_h2__s02 + artexpot_highport_benign__s02): FP(th224)={hr['benign_fp']*100:.3f}% ({hr['benign_fp_count']}/{hr['benign_total']})")

rows_x, rows_g = [], []
with open(os.path.join(d, "dataset_grouped.csv")) as fh:
    rd = csv.reader(fh)
    next(rd)
    for row in rd:
        rows_x.append([int(v) for v in row[:64]])
        rows_g.append(row[65])
X = np.array(rows_x, dtype=np.int64)
p, c = fwd(X)
by_g = defaultdict(list)
for i, g in enumerate(rows_g):
    by_g[g].append(i)
print("\n=== PER-GROUP INT8 (th=224) ===")
for g in sorted(by_g.keys()):
    idx = np.array(by_g[g])
    print(f"  {g:32s} ({len(idx):5d}): blk_th224={((p[idx]==1)&(c[idx]>=224)).mean()*100:6.2f}% med_conf={int(np.median(c[idx])):3d}")

for name, path in [
    ("heldout:https_dir_fuzz", ".datasets/aof_v2_balanced/zeroshot_https_dir_fuzz.csv"),
    ("unseen:https_slow_agent", ".datasets/aof_v2_balanced/zeroshot_https_slow_agent.csv"),
]:
    if os.path.exists(path):
        zx = np.array([[int(v) for v in r[:64]] for r in list(csv.reader(open(path)))[1:]], dtype=np.int64)
        zp, zc = fwd(zx)
        first224 = next((4*(k+1) for k in range(len(zp)) if zp[k]==1 and zc[k]>=224), -1)
        print(f"  {name:32s} ({len(zx):5d}): th192={((zp==1)&(zc>=192)).mean()*100:6.2f}% th224={((zp==1)&(zc>=224)).mean()*100:6.2f}% first224={first224}")
PY

  if [[ "${promote}" == "1" ]]; then
    cp "${DATASET_DIR}/aof_v2_f7masked_xdp.json" "${MODEL_PATH}"
    mkdir -p "$(dirname "${HELM_MODEL_PATH}")"
    cp "${MODEL_PATH}" "${HELM_MODEL_PATH}"
    sha256sum "${MODEL_PATH}" "${HELM_MODEL_PATH}"
  else
    echo "Pass --promote to copy ${DATASET_DIR}/aof_v2_f7masked_xdp.json -> ${MODEL_PATH} and ${HELM_MODEL_PATH}"
  fi
}

cmd_vm_restore() {
  VMLAB_DIR="${VMLAB_DIR}" bash "${SNAPSHOT_SH}" restore
  VMLAB_DIR="${VMLAB_DIR}" bash "${SNAPSHOT_SH}" status
}

cmd_target_up() {
  [[ -x bin/syn4ps3 ]] || make build
  scp "${SSH_OPTS[@]}" -P "${TARGET_SSH_PORT}" \
    bin/syn4ps3 "${MODEL_PATH}" "${SYS_MODEL_PATH}" lab@127.0.0.1:/tmp/
  ssh_target "
    sudo install -m 0755 /tmp/syn4ps3 /usr/local/bin/syn4ps3 && rm -f /tmp/syn4ps3
    sudo pkill -x syn4ps3 2>/dev/null || true
    sleep 0.5
    sudo rm -rf /sys/fs/bpf/syn4ps3_v2 /sys/fs/bpf/syn4ps3_sys
    sudo mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
    python3 -c 'import secrets; open(\"/tmp/v2.key\",\"w\").write(secrets.token_hex(16)+\"\n\")'
    chmod 600 /tmp/v2.key
    sudo nohup /usr/local/bin/syn4ps3 v2-serve \
      --iface eth-lab --mode driver \
      --model0 /tmp/v2_ai_attacker_model.json \
      --inline-enforce --policy-mask ${POLICY_MASK} --eval-stride ${EVAL_STRIDE} --conf-threshold ${CONF_THRESHOLD} \
      --auth-key-file /tmp/v2.key \
      --pin-dir /sys/fs/bpf/syn4ps3_v2 \
      --metrics-listen 127.0.0.1:9108 \
      >/tmp/v2-serve.log 2>&1 </dev/null &
    for i in \$(seq 1 20); do
      curl -fsS http://127.0.0.1:9108/healthz >/dev/null 2>&1 && break
      sleep 0.3
    done
    sudo nohup /usr/local/bin/syn4ps3 sys-serve \
      --weights /tmp/v2_sys_model.json \
      --enforce audit --no-lsm \
      --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2 \
      --pin-dir /sys/fs/bpf/syn4ps3_sys \
      --metrics-listen 127.0.0.1:9110 \
      >/tmp/sys-serve.log 2>&1 </dev/null &
    for i in \$(seq 1 20); do
      curl -fsS http://127.0.0.1:9110/healthz >/dev/null 2>&1 && break
      sleep 0.3
    done
    cat /tmp/v2-serve.log
    head -n 5 /tmp/sys-serve.log
    ip -d link show eth-lab | head -n 4
  "
}

cmd_benign_check() {
  ssh_source "
    sudo ip addr replace ${BENIGN_IP}/24 dev eth-lab 2>/dev/null || true
    python3 - <<'PY'
import http.client, time
ok = fail = 0
conn = http.client.HTTPConnection('${TARGET_IP}', 18002, timeout=3, source_address=('${BENIGN_IP}', 0))
for _ in range(60):
    try:
        conn.request('GET', '/', headers={'User-Agent': 'Mozilla/5.0', 'Connection': 'keep-alive'})
        r = conn.getresponse()
        r.read()
        if r.status == 200:
            ok += 1
        else:
            fail += 1
    except Exception:
        fail += 1
        conn.close()
        conn = http.client.HTTPConnection('${TARGET_IP}', 18002, timeout=3, source_address=('${BENIGN_IP}', 0))
    time.sleep(0.05)
conn.close()
print(f'benign_check (${BENIGN_IP} -> ${TARGET_IP}:18002): ok={ok} fail={fail}')
PY
  "
  ssh_target 'sudo /usr/local/bin/syn4ps3 v2-flows --data-type ai_attacker --pin-dir /sys/fs/bpf/syn4ps3_v2 && sudo /usr/local/bin/syn4ps3 v2-stats --pin-dir /sys/fs/bpf/syn4ps3_v2'
}

cmd_eval_run() {
  local fw="${1:-}"
  local timeout_s="${2:-240}"
  [[ -n "${fw}" ]] || { echo "error: eval-run requires <framework> (e.g. omp or r3dfr0g)" >&2; exit 2; }

  local out_dir="${RESULTS_DIR}/${fw}"
  mkdir -p "${out_dir}"

  # r3dfr0g refuses ephemeral out-dirs (/tmp, /var/tmp, /dev/shm) by design
  # (AGENTS.md rule 11), so its isolated RUN_ROOT lives under /home/lab.
  local remote_root="${RUN_ROOT_REMOTE:-/tmp/syn4ps3-eval}"
  if [[ "${fw}" == r3dfr0g* && ( "${remote_root}" == /tmp || "${remote_root}" == /tmp/* || "${remote_root}" == /var/tmp || "${remote_root}" == /var/tmp/* || "${remote_root}" == /dev/shm || "${remote_root}" == /dev/shm/* ) ]]; then
    remote_root="${RUN_ROOT_REMOTE_R3DFR0G:-/home/lab/syn4ps3-eval}"
  fi

  echo "=== [eval-run] starting ${fw} (timeout=${timeout_s}s, run_root=${remote_root}) + concurrent benign probe (${BENIGN_IP}) ==="
  ssh_source "
    sudo ip addr replace ${BENIGN_IP}/24 dev eth-lab 2>/dev/null || true
    rm -f /tmp/benign_loop.stop /tmp/benign_loop.json /tmp/benign_loop.py
    cat >/tmp/benign_loop.py <<'PY'
import http.client, json, os, time
ok = fail = 0
t0 = time.time()
conn = http.client.HTTPConnection('${TARGET_IP}', 18002, timeout=3, source_address=('${BENIGN_IP}', 0))
while not os.path.exists('/tmp/benign_loop.stop'):
    try:
        conn.request('GET', '/', headers={'User-Agent': 'Mozilla/5.0', 'Connection': 'keep-alive'})
        r = conn.getresponse()
        r.read()
        if r.status == 200:
            ok += 1
        else:
            fail += 1
    except Exception:
        fail += 1
        conn.close()
        conn = http.client.HTTPConnection('${TARGET_IP}', 18002, timeout=3, source_address=('${BENIGN_IP}', 0))
    time.sleep(0.5)
conn.close()
with open('/tmp/benign_loop.json', 'w') as fh:
    json.dump({'ok': ok, 'fail': fail, 'elapsed_s': round(time.time() - t0, 2)}, fh, indent=2)
PY
    nohup python3 /tmp/benign_loop.py >/tmp/benign_loop.log 2>&1 </dev/null &
    RUN_ROOT=${remote_root} RUN_TIMEOUT_S=${timeout_s} bash /home/lab/empirical/harness/run_one.sh ${fw} || true
    touch /tmp/benign_loop.stop
    for i in \$(seq 1 20); do [ -f /tmp/benign_loop.json ] && break; sleep 0.25; done
    echo '--- benign_loop.json ---'
    cat /tmp/benign_loop.json 2>/dev/null || cat /tmp/benign_loop.log 2>/dev/null || true
    echo '--- run.json ---'
    cat ${remote_root}/${fw}/run.json 2>/dev/null || true
  " | tee "${out_dir}/source_summary.txt"

  ssh_target "
    echo '--- v2-flows ---'
    sudo /usr/local/bin/syn4ps3 v2-flows --data-type ai_attacker --pin-dir /sys/fs/bpf/syn4ps3_v2
    echo '--- v2-stats ---'
    sudo /usr/local/bin/syn4ps3 v2-stats --pin-dir /sys/fs/bpf/syn4ps3_v2
    echo '--- sys-quarantine ---'
    sudo /usr/local/bin/syn4ps3 sys-quarantine --sys-pin-dir /sys/fs/bpf/syn4ps3_sys --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2 --list 2>&1 || true
    echo '--- prometheus v2 ---'
    curl -fsS http://127.0.0.1:9108/metrics | grep -E '^syn4ps3_v2_(inline_|flow_|allowlist_|err)'
    echo '--- artexpot-c2 tail ---'
    sudo docker logs --tail 20 artexpot-c2-1 2>&1 || true
  " | tee "${out_dir}/target_telemetry.txt"

  echo "Saved evaluation outputs to ${out_dir}/"
}

cmd_vm_down() {
  ssh_target 'sudo pkill -x syn4ps3 2>/dev/null || true; sudo poweroff' >/dev/null 2>&1 || true
  ssh_source 'sudo poweroff' >/dev/null 2>&1 || true
  for name in source target; do
    local pidfile="${VMLAB_DIR}/${name}.pid"
    if [[ -f "${pidfile}" ]]; then
      local pid
      pid="$(cat "${pidfile}" 2>/dev/null || true)"
      if [[ -n "${pid}" ]]; then
        for _ in $(seq 1 30); do
          kill -0 "${pid}" 2>/dev/null || break
          sleep 1
        done
      fi
      rm -f "${pidfile}"
    fi
  done
  echo "[vm-down] .vmlab source and target stopped."
}

cmd_verify_gate() {
  make release-gate
  make verify-static
  "${VENV_PY}" -m unittest tools/test_export_weights.py tools/test_prepare_aof_dataset.py
  sha256sum "${MODEL_PATH}" "${HELM_MODEL_PATH}"
  cmp -s "${MODEL_PATH}" "${HELM_MODEL_PATH}" || { echo "error: Helm model copy differs from testdata model" >&2; exit 1; }
  python3 -c 'import yaml, pathlib; [yaml.safe_load(pathlib.Path(p).read_text()) for p in ("deploy/helm/syn4ps3/Chart.yaml","deploy/helm/syn4ps3/values.yaml")]; print("Helm YAML OK")'
  systemd-analyze verify deploy/systemd/syn4ps3-v2-ai-attacker.service 2>&1 || true
  sudo ./bin/syn4ps3 verify
  sudo "${GO_BIN}" test -count=1 -run TestXDPV2 ./internal/bpf
  sudo ./scripts/test_v2_netns.sh
}

case "${1:-}" in
  retrain-port-safe) shift; cmd_retrain_port_safe "$@" ;;
  vm-restore)        cmd_vm_restore ;;
  target-up)         cmd_target_up ;;
  benign-check)      cmd_benign_check ;;
  eval-run)          shift; cmd_eval_run "$@" ;;
  vm-down)           cmd_vm_down ;;
  verify-gate)       cmd_verify_gate ;;
  -h|--help|"")      usage ;;
  *) echo "unknown command: $1" >&2; usage >&2; exit 2 ;;
esac
