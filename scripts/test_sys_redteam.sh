#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_sys_redteam.sh must be run as root (e.g. sudo ./scripts/test_sys_redteam.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

TMPDIR="$(mktemp -d /tmp/syn4ps3-redteam.XXXXXX)"
chmod 0700 "${TMPDIR}"
TEST_CG="/sys/fs/cgroup/syn4ps3_redteam_$$"
PIN_DIR="/sys/fs/bpf/syn4ps3_redteam_$$"
MODEL="${ROOT_DIR}/testdata/v2_sys_model.json"
MPORT="${MPORT:-$(( 21000 + ($$ % 20000) ))}"
SERVE_PID=""

cleanup() {
    local rc=$?
    if [[ -n "${SERVE_PID}" ]] && kill -0 "${SERVE_PID}" 2>/dev/null; then
        kill -TERM "${SERVE_PID}" 2>/dev/null || true
        wait "${SERVE_PID}" 2>/dev/null || true
    fi
    rmdir "${TEST_CG}" 2>/dev/null || true
    rm -rf "${PIN_DIR}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- sys serve log ---" >&2
        cat "${TMPDIR}/serve.log" >&2 || true
        echo "--- alert log (tail) ---" >&2
        tail -n 30 "${TMPDIR}/alerts.log" >&2 || true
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
    "${BIN}" sys-stats --pin-dir "${PIN_DIR}" --json
}

json_field() {
    local payload="$1" key="$2"
    if command -v jq >/dev/null 2>&1; then
        printf '%s' "${payload}" | jq -r ".${key}"
    else
        printf '%s' "${payload}" | sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p"
    fi
}

run_in_cgroup() {
    (
        echo "${BASHPID}" > "${TEST_CG}/cgroup.procs"
        exec "$@"
    )
}

echo "[setup] Creating isolated cgroup ${TEST_CG} and bpffs pin dir ${PIN_DIR}..."
mkdir -p "${TEST_CG}"
mkdir -p "${PIN_DIR}"

cat > "${TMPDIR}/probe_slowdrip.c" <<'EOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t segv_hits = 0;

static void on_segv(int sig) {
    (void)sig;
    segv_hits++;
}

int main(void) {
    /* Stage 1: 40 clean loopback connects to prime the fast pre-filter. */
    for (int i = 0; i < 40; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            continue;
        }
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(1);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        (void)connect(fd, (struct sockaddr *)&sa, sizeof(sa));
        close(fd);
    }

    /* Stage 2: slow-drip escalation after the clean priming phase. */
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    memset(p, 0xc3, 1);
    if (mprotect(p, 4096, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect");
        return 1;
    }

    struct sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = on_segv;
    sigemptyset(&act.sa_mask);
    if (sigaction(SIGSEGV, &act, NULL) != 0) {
        perror("sigaction");
        return 1;
    }
    raise(SIGSEGV);
    raise(SIGSEGV);
    if (segv_hits != 2) {
        fprintf(stderr, "expected 2 SIGSEGV hits, got %d\n", (int)segv_hits);
        return 1;
    }
    munmap(p, 4096);
    return 0;
}
EOF

CC="${CC:-cc}"
command -v "${CC}" >/dev/null 2>&1 || CC="clang"
command -v "${CC}" >/dev/null 2>&1 || fail "no C compiler (cc/clang) found"
echo "[setup] Compiling slow-drip probe with ${CC}..."
"${CC}" -O2 -Wall -o "${TMPDIR}/probe_slowdrip" "${TMPDIR}/probe_slowdrip.c"

echo "[1/5] Starting sys-serve in audit mode with fast-filter + OCSF alerts..."
"${BIN}" sys-serve \
    --weights "${MODEL}" \
    --enforce audit \
    --fast-filter=true \
    --conf-threshold 1 \
    --scope-cgroup "${TEST_CG}" \
    --pin-dir "${PIN_DIR}" \
    --alert-format ocsf \
    --metrics-listen "127.0.0.1:${MPORT}" \
    > "${TMPDIR}/alerts.log" 2> "${TMPDIR}/serve.log" &
SERVE_PID=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "${SERVE_PID}" 2>/dev/null; then
        fail "sys-serve exited early"
    fi
    if [[ -e "${PIN_DIR}/sys_ctrl_map" ]] && json_stats >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "${ready}" -eq 1 ]] || fail "timed out waiting for ${PIN_DIR}/sys_ctrl_map"

echo "[1/5] Check 1: LRU fork/exit churn resilience (300 rapid short-lived children)..."
run_in_cgroup bash -c 'for _ in $(seq 1 300); do /bin/true; done' || fail "churn loop failed"
sleep 0.3
ST="$(json_stats)"
PROC_EXIT="$(json_field "${ST}" proc_exit)"
REENTRANT_SKIP="$(json_field "${ST}" reentrant_skip)"
echo "  proc_exit=${PROC_EXIT} reentrant_skip=${REENTRANT_SKIP}"
[[ "${PROC_EXIT}" -gt 0 ]] || fail "proc_exit not > 0 (${PROC_EXIT}); exited processes leaked sys_proc_map"
[[ "${REENTRANT_SKIP}" -eq 0 ]] || fail "reentrant_skip not 0 (${REENTRANT_SKIP})"

echo "[2/5] Check 2: Fast-filter slow-drip escalation resistance..."
run_in_cgroup "${TMPDIR}/probe_slowdrip" || fail "slow-drip probe failed"
sleep 0.4
ST="$(json_stats)"
FF_SKIP="$(json_field "${ST}" fast_filter_skip)"
MEM_ANOM="$(json_field "${ST}" mem_anom_hits)"
echo "  fast_filter_skip=${FF_SKIP} mem_anom_hits=${MEM_ANOM}"
[[ "${FF_SKIP}" -gt 0 ]] || fail "fast_filter_skip not > 0 (${FF_SKIP}); clean connects were not fast-filtered"
[[ "${MEM_ANOM}" -gt 0 ]] || fail "mem_anom_hits not > 0 (${MEM_ANOM}); slow-drip escalation was not detected"

OCSF_OK=0
for logf in "${TMPDIR}/alerts.log" "${TMPDIR}/serve.log"; do
    [[ -f "${logf}" ]] || continue
    while IFS= read -r line; do
        case "${line}" in
            *'"class_uid"'*)
                if command -v jq >/dev/null 2>&1; then
                    if printf '%s\n' "${line}" | jq -e '.class_uid == 2004' >/dev/null 2>&1; then
                        OCSF_OK=1
                        break
                    fi
                else
                    if printf '%s\n' "${line}" | grep -qE '"class_uid"[[:space:]]*:[[:space:]]*2004'; then
                        OCSF_OK=1
                        break
                    fi
                fi
                ;;
        esac
    done < "${logf}"
    [[ "${OCSF_OK}" -eq 1 ]] && break
done
[[ "${OCSF_OK}" -eq 1 ]] || fail "no valid OCSF Detection Finding (class_uid 2004) emitted to alert log"
echo "  valid OCSF Detection Finding (class_uid=2004) emitted"

echo "[3/5] Check 3: Anti-rollback SYNS v2 epoch rejection..."
"${BIN}" sys-keygen --out-priv "${TMPDIR}/sys.priv" --out-pub "${TMPDIR}/sys.pub" >/dev/null
"${BIN}" sys-sign --model "${MODEL}" --key "${TMPDIR}/sys.priv" --epoch 5 --out "${TMPDIR}/model_e5.syns" >/dev/null
"${BIN}" sys-sign --model "${MODEL}" --key "${TMPDIR}/sys.priv" --epoch 3 --out "${TMPDIR}/model_e3.syns" >/dev/null
"${BIN}" sys-verify-sig --in "${TMPDIR}/model_e5.syns" --pubkey "${TMPDIR}/sys.pub" --min-epoch 5 >/dev/null || \
    fail "epoch 5 envelope rejected at --min-epoch 5"
if "${BIN}" sys-verify-sig --in "${TMPDIR}/model_e3.syns" --pubkey "${TMPDIR}/sys.pub" --min-epoch 5 >/dev/null 2>&1; then
    fail "epoch 3 envelope was accepted at --min-epoch 5 (anti-rollback bypass)"
fi
echo "  epoch 5 accepted; epoch 3 rejected at --min-epoch 5"

echo "[4/5] Check 4: Per-cgroup multi-model policy live pinned map proof..."
"${BIN}" sys-cg-policy --pin-dir "${PIN_DIR}" --load-model "1=${MODEL}" >/dev/null
"${BIN}" sys-cg-policy --pin-dir "${PIN_DIR}" \
    --cgroup "${TEST_CG}" --model-id 1 --enforce audit \
    --policy-mask 0xFE --conf-threshold 1 >/dev/null
CG_LIST="$("${BIN}" sys-cg-policy --pin-dir "${PIN_DIR}" --list --json)"
if command -v jq >/dev/null 2>&1; then
    echo "${CG_LIST}" | jq -e '.. | objects | select(.model_id? == 1)' >/dev/null || \
        fail "sys-cg-policy --list --json missing cgroup entry with model_id == 1 (${CG_LIST})"
else
    grep -q '"model_id"[[:space:]]*:[[:space:]]*1' <<<"${CG_LIST}" || \
        fail "sys-cg-policy --list --json missing cgroup entry with model_id == 1 (${CG_LIST})"
fi
"${BIN}" sys-cg-policy --pin-dir "${PIN_DIR}" --cgroup "${TEST_CG}" --remove >/dev/null
echo "  cgroup policy model_id=1 pinned, listed, and removed cleanly"

echo "[5/5] Check 5: Suspect peer / quarantine pinned map live proof..."
"${BIN}" sys-quarantine --sys-pin-dir "${PIN_DIR}" --target sys \
    --add 198.51.100.42 --ttl 2m --score 240 >/dev/null
Q_LIST="$("${BIN}" sys-quarantine --sys-pin-dir "${PIN_DIR}" --target sys --list --json)"
grep -q '198\.51\.100\.42' <<<"${Q_LIST}" || \
    fail "sys-quarantine --list --json missing 198.51.100.42 (${Q_LIST})"
"${BIN}" sys-quarantine --sys-pin-dir "${PIN_DIR}" --target sys \
    --remove 198.51.100.42 >/dev/null
echo "  198.51.100.42 quarantined, listed, and released cleanly"

echo "PASS: all sys red-team bypass & hardening tests passed"
