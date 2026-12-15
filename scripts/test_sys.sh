#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/test_sys.sh must be run as root (e.g. sudo ./scripts/test_sys.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi

TMPDIR="$(mktemp -d /tmp/syn4ps3-sys.XXXXXX)"
chmod 0700 "${TMPDIR}"
TEST_CG="/sys/fs/cgroup/syn4ps3_test_$$"
PIN_DIR="/sys/fs/bpf/syn4ps3_sys_test_$$"
METRICS_ADDR="127.0.0.1:19110"
MODEL="${ROOT_DIR}/testdata/v2_sys_model.json"
SERVE_PID=""
RECORD_PID=""
WORK_PID=""

cleanup() {
    local rc=$?
    for pid in "${RECORD_PID}" "${SERVE_PID}" "${WORK_PID}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rmdir "${TEST_CG}" 2>/dev/null || true
    rm -rf "${PIN_DIR}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- sys serve log ---" >&2
        cat "${TMPDIR}/serve.log" >&2 || true
        echo "--- sys serve events (tail) ---" >&2
        tail -n 50 "${TMPDIR}/events.jsonl" >&2 || true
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
    # json_field <json> <key>
    local payload="$1" key="$2"
    if command -v jq >/dev/null 2>&1; then
        printf '%s' "${payload}" | jq -r ".${key}"
    else
        printf '%s' "${payload}" | sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p"
    fi
}

run_in_cgroup() {
    # Run a command confined to the isolated test cgroup.
    (
        echo "${BASHPID}" > "${TEST_CG}/cgroup.procs"
        exec "$@"
    )
}

echo "[setup] Creating isolated cgroup ${TEST_CG} and bpffs pin dir ${PIN_DIR}..."
mkdir -p "${TEST_CG}"
mkdir -p "${PIN_DIR}"

cat > "${TMPDIR}/probe_mem.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

static volatile sig_atomic_t segv_hits = 0;

static void segv_handler(int sig) {
    (void)sig;
    segv_hits++;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] != '\0') {
        FILE *f = fopen(argv[1], "w");
        if (!f) {
            perror("open cgroup.procs");
            return 1;
        }
        if (fprintf(f, "%ld\n", (long)getpid()) < 0 || fclose(f) != 0) {
            perror("write cgroup.procs");
            return 1;
        }
    }

    if (argc > 2 && argv[2][0] != '\0') {
        if (prctl(PR_SET_NAME, argv[2], 0, 0, 0) != 0) {
            perror("prctl PR_SET_NAME");
            return 1;
        }
    }

    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        if (errno == EPERM) {
            fprintf(stderr, "mmap RW denied: EPERM\n");
            return 42;
        }
        perror("mmap RW");
        return 1;
    }

    if (mprotect(p, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        if (errno == EPERM) {
            fprintf(stderr, "mprotect RWX denied: EPERM\n");
            return 42;
        }
        perror("mprotect RWX");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = segv_handler;
    sa.sa_flags = SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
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

cat > "${TMPDIR}/probe_memfd.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_memfd_create
#if defined(__x86_64__)
#define SYS_memfd_create 319
#elif defined(__aarch64__)
#define SYS_memfd_create 279
#endif
#endif

int main(void) {
    int fd = (int)syscall(SYS_memfd_create, "syn4ps3_probe", 0);
    if (fd < 0) {
        perror("memfd_create");
        return 1;
    }
    close(fd);
    return 0;
}
EOF

CC="${CC:-cc}"
command -v "${CC}" >/dev/null 2>&1 || CC="clang"
command -v "${CC}" >/dev/null 2>&1 || fail "no C compiler (cc/clang) found"
echo "[setup] Compiling helper probes with ${CC}..."
"${CC}" -O2 -Wall -o "${TMPDIR}/probe_mem" "${TMPDIR}/probe_mem.c"
"${CC}" -O2 -Wall -o "${TMPDIR}/probe_impostor" "${TMPDIR}/probe_mem.c"
"${CC}" -O2 -Wall -o "${TMPDIR}/probe_memfd" "${TMPDIR}/probe_memfd.c"

echo "[1/4] Starting sys-serve in audit mode (scoped to ${TEST_CG})..."
"${BIN}" sys-serve \
    --weights "${MODEL}" \
    --enforce audit \
    --audit-all \
    --scope-cgroup "${TEST_CG}" \
    --pin-dir "${PIN_DIR}" \
    --metrics-listen "${METRICS_ADDR}" \
    --json > "${TMPDIR}/events.jsonl" 2> "${TMPDIR}/serve.log" &
SERVE_PID=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "${SERVE_PID}" 2>/dev/null; then
        fail "sys-serve exited early"
    fi
    if json_stats >/dev/null 2>&1 && [[ "$(curl -fsS "http://${METRICS_ADDR}/healthz" 2>/dev/null || true)" == "ok" ]]; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "${ready}" -eq 1 ]] || fail "timed out waiting for sys-serve readiness"

METRICS="$(curl -fsS "http://${METRICS_ADDR}/metrics")"
grep -q 'syn4ps3_sys_events_total' <<<"${METRICS}" || fail "metrics missing syn4ps3_sys_events_total"
grep -q 'syn4ps3_sys_evals_total' <<<"${METRICS}" || fail "metrics missing syn4ps3_sys_evals_total"

echo "[1/4] Running probe_mem and probe_memfd inside ${TEST_CG}..."
run_in_cgroup "${TMPDIR}/probe_mem" || fail "probe_mem failed in audit mode"
run_in_cgroup "${TMPDIR}/probe_memfd" || fail "probe_memfd failed in audit mode"
# Give ring buffer consumer a moment to drain events.
sleep 0.3

ST="$(json_stats)"
EVENTS_TOTAL="$(json_field "${ST}" events_total)"
EVAL_COUNT="$(json_field "${ST}" eval_count)"
MEM_ANOM="$(json_field "${ST}" mem_anom_hits)"
PROCS_JSON="$("${BIN}" sys-procs --pin-dir "${PIN_DIR}" --json)"
echo "${PROCS_JSON}" | jq -e 'type == "array"' >/dev/null 2>&1 || \
    echo "${PROCS_JSON}" | grep -q '\[' || fail "sys-procs --json did not return a JSON array"

[[ "${EVENTS_TOTAL}" -gt 0 ]] || fail "events_total not > 0 (${EVENTS_TOTAL})"
[[ "${EVAL_COUNT}" -gt 0 ]] || fail "eval_count not > 0 (${EVAL_COUNT})"
[[ "${MEM_ANOM}" -gt 0 ]] || fail "mem_anom_hits not > 0 (${MEM_ANOM})"
echo "  events_total=${EVENTS_TOTAL} eval_count=${EVAL_COUNT} mem_anom_hits=${MEM_ANOM}"

echo "[2/4] Synchronous BPF LSM enforcement (scoped to ${TEST_CG})..."
if grep -qE '(^|,)bpf(,|$)' /sys/kernel/security/lsm 2>/dev/null; then
    echo "  bpf LSM active; promoting to lsm enforcement with zero detach..."
    "${BIN}" sys-policy --pin-dir "${PIN_DIR}" \
        --enforce lsm --policy-mask 0xFF --conf-threshold 1 >/dev/null

    LSM_DENY_BEFORE="$(json_field "$(json_stats)" lsm_deny)"
    set +e
    "${TMPDIR}/probe_mem" "${TEST_CG}/cgroup.procs" >/dev/null 2>&1
    rc=$?
    set -e
    [[ "${rc}" -eq 42 ]] || fail "probe_mem inside ${TEST_CG} expected exit 42 (EPERM), got ${rc}"
    sleep 0.3
    LSM_DENY_AFTER="$(json_field "$(json_stats)" lsm_deny)"
    [[ "${LSM_DENY_AFTER}" -gt "${LSM_DENY_BEFORE}" ]] || \
        fail "lsm_deny did not increase (${LSM_DENY_BEFORE} -> ${LSM_DENY_AFTER})"

    SCOPE_BYPASS_BEFORE="$(json_field "$(json_stats)" scope_bypass)"
    set +e
    "${TMPDIR}/probe_mem" >/dev/null 2>&1
    rc=$?
    set -e
    [[ "${rc}" -eq 0 ]] || fail "probe_mem outside ${TEST_CG} expected exit 0, got ${rc}"
    sleep 0.3
    SCOPE_BYPASS_AFTER="$(json_field "$(json_stats)" scope_bypass)"
    [[ "${SCOPE_BYPASS_AFTER}" -gt "${SCOPE_BYPASS_BEFORE}" ]] || \
        fail "scope_bypass did not increase (${SCOPE_BYPASS_BEFORE} -> ${SCOPE_BYPASS_AFTER})"

    echo "  live allowlist comm=probe_mem..."
    "${BIN}" sys-allowlist add --pin-dir "${PIN_DIR}" --comm probe_mem >/dev/null
    ALLOW_BEFORE="$(json_field "$(json_stats)" allowlist_skip)"
    set +e
    "${TMPDIR}/probe_mem" "${TEST_CG}/cgroup.procs" >/dev/null 2>&1
    rc=$?
    set -e
    [[ "${rc}" -eq 0 ]] || fail "allowlisted probe_mem inside ${TEST_CG} expected exit 0, got ${rc}"
    sleep 0.3
    ALLOW_AFTER="$(json_field "$(json_stats)" allowlist_skip)"
    [[ "${ALLOW_AFTER}" -gt "${ALLOW_BEFORE}" ]] || \
        fail "allowlist_skip did not increase (${ALLOW_BEFORE} -> ${ALLOW_AFTER})"
    "${BIN}" sys-allowlist del --pin-dir "${PIN_DIR}" --comm probe_mem >/dev/null

    echo "  anti-spoofing (dev, ino) binary allowlist..."
    "${BIN}" sys-allowlist add --pin-dir "${PIN_DIR}" --binary "${TMPDIR}/probe_mem" >/dev/null
    INODE_SKIP_BEFORE="$(json_field "$(json_stats)" inode_allow_skip)"
    set +e
    "${TMPDIR}/probe_mem" "${TEST_CG}/cgroup.procs" "renamed_proc" >/dev/null 2>&1
    rc=$?
    set -e
    [[ "${rc}" -eq 0 ]] || fail "inode-allowlisted probe_mem with renamed comm expected exit 0, got ${rc}"
    sleep 0.3
    INODE_SKIP_AFTER="$(json_field "$(json_stats)" inode_allow_skip)"
    [[ "${INODE_SKIP_AFTER}" -gt "${INODE_SKIP_BEFORE}" ]] || \
        fail "inode_allow_skip did not increase (${INODE_SKIP_BEFORE} -> ${INODE_SKIP_AFTER})"
    LSM_DENY_IMPOSTOR_BEFORE="$(json_field "$(json_stats)" lsm_deny)"
    set +e
    "${TMPDIR}/probe_impostor" "${TEST_CG}/cgroup.procs" "probe_mem" >/dev/null 2>&1
    rc=$?
    set -e
    [[ "${rc}" -eq 42 ]] || fail "impostor probe_impostor with comm=probe_mem expected exit 42 (EPERM), got ${rc}"
    sleep 0.3
    LSM_DENY_IMPOSTOR_AFTER="$(json_field "$(json_stats)" lsm_deny)"
    [[ "${LSM_DENY_IMPOSTOR_AFTER}" -gt "${LSM_DENY_IMPOSTOR_BEFORE}" ]] || \
        fail "lsm_deny did not increase on impostor (${LSM_DENY_IMPOSTOR_BEFORE} -> ${LSM_DENY_IMPOSTOR_AFTER})"
    "${BIN}" sys-allowlist del --pin-dir "${PIN_DIR}" --binary "${TMPDIR}/probe_mem" >/dev/null
    echo "  inode_allow_skip ${INODE_SKIP_BEFORE} -> ${INODE_SKIP_AFTER}, impostor lsm_deny ${LSM_DENY_IMPOSTOR_BEFORE} -> ${LSM_DENY_IMPOSTOR_AFTER}"

    echo "  instant failsafe revert to audit..."
    "${BIN}" sys-policy --pin-dir "${PIN_DIR}" \
        --enforce audit --policy-mask 0xFE --conf-threshold 220 >/dev/null
    set +e
    "${TMPDIR}/probe_mem" "${TEST_CG}/cgroup.procs" >/dev/null 2>&1
    rc=$?
    set -e
    [[ "${rc}" -eq 0 ]] || fail "probe_mem inside ${TEST_CG} after audit revert expected exit 0, got ${rc}"
    echo "  lsm_deny ${LSM_DENY_BEFORE} -> ${LSM_DENY_AFTER}, scope_bypass ${SCOPE_BYPASS_BEFORE} -> ${SCOPE_BYPASS_AFTER}"
else
    echo "  bpf LSM not present in /sys/kernel/security/lsm; skipping synchronous LSM assertions"
fi

echo "[3/4] Atomic double-buffered model hot-swap..."
SWAP1="$("${BIN}" sys-swap --pin-dir "${PIN_DIR}" --model-id 0 --weights "${MODEL}" --json)"
SLOT1="$(json_field "${SWAP1}" active_slot)"
[[ "${SLOT1}" -eq 1 ]] || fail "expected active_slot 1 after first swap, got ${SLOT1}"
SWAP2="$("${BIN}" sys-swap --pin-dir "${PIN_DIR}" --model-id 0 --weights "${MODEL}" --json)"
SLOT2="$(json_field "${SWAP2}" active_slot)"
[[ "${SLOT2}" -eq 0 ]] || fail "expected active_slot 0 after second swap, got ${SLOT2}"
echo "  active_slot 0 -> ${SLOT1} -> ${SLOT2}"

echo "[4/4] sys-record capture -> sys-train --dataset round-trip..."
kill -TERM "${SERVE_PID}" 2>/dev/null || true
wait "${SERVE_PID}" 2>/dev/null || true
SERVE_PID=""

# Spawn benign processes in the background to generate sample events.
(
    end=$((SECONDS + 4))
    while [[ "${SECONDS}" -lt "${end}" ]]; do
        /bin/true &
        wait || true
        sleep 0.05
    done
) &
WORK_PID=$!

"${BIN}" sys-record \
    --weights "${MODEL}" \
    --out "${TMPDIR}/recorded.csv" \
    --label benign_sys \
    --duration 2s \
    --max-samples 50 > "${TMPDIR}/record.log" 2>&1 || {
        cat "${TMPDIR}/record.log" >&2 || true
        fail "sys-record failed"
    }
kill -TERM "${WORK_PID}" 2>/dev/null || true
wait "${WORK_PID}" 2>/dev/null || true
WORK_PID=""

[[ -s "${TMPDIR}/recorded.csv" ]] || fail "recorded.csv missing or empty"
ROW_COUNT="$(awk 'END {print NR}' "${TMPDIR}/recorded.csv")"
[[ "${ROW_COUNT}" -ge 2 ]] || fail "recorded.csv has no sample rows (lines=${ROW_COUNT})"
head -n 1 "${TMPDIR}/recorded.csv" | grep -qi 'label' || fail "recorded.csv missing label header"

"${BIN}" sys-train \
    --dataset "${TMPDIR}/recorded.csv" \
    --epochs 10 \
    --out-weights "${TMPDIR}/retrained.json" \
    --out-samples "" > "${TMPDIR}/train.log" 2>&1 || {
        cat "${TMPDIR}/train.log" >&2 || true
        fail "sys-train --dataset failed"
    }
[[ -s "${TMPDIR}/retrained.json" ]] || fail "retrained.json missing or empty"
echo "  recorded ${ROW_COUNT} CSV lines; retrained model at ${TMPDIR}/retrained.json"

echo "PASS: all sys live kernel E2E tests passed"
