#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/bench_sys.sh must be run as root (e.g. sudo ./scripts/bench_sys.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
MODEL="${ROOT_DIR}/testdata/v2_sys_model.json"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi
if [[ ! -f "${MODEL}" ]]; then
    echo "error: ${MODEL} not found" >&2
    exit 1
fi

ITERS="${BENCH_ITERS:-2000}"
EXEC_ITERS="${BENCH_EXEC_ITERS:-100}"
TMPDIR="$(mktemp -d /tmp/syn4ps3-sysbench.XXXXXX)"
chmod 0700 "${TMPDIR}"
PIN_DIR="/sys/fs/bpf/syn4ps3_sys_bench_$$"
SERVE_PID=""

cleanup() {
    local rc=$?
    if [[ -n "${SERVE_PID}" ]] && kill -0 "${SERVE_PID}" 2>/dev/null; then
        kill -TERM "${SERVE_PID}" 2>/dev/null || true
        wait "${SERVE_PID}" 2>/dev/null || true
    fi
    SERVE_PID=""
    rm -rf "${PIN_DIR}" 2>/dev/null || true
    rm -rf "${TMPDIR}"
    exit "${rc}"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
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

CC="${CC:-cc}"
command -v "${CC}" >/dev/null 2>&1 || CC="clang"
command -v "${CC}" >/dev/null 2>&1 || fail "no C compiler (cc/clang) found"

cat > "${TMPDIR}/bench_syscalls.c" <<'EOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static inline unsigned long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

static int cmp_ull(const void *a, const void *b) {
    unsigned long long x = *(const unsigned long long *)a;
    unsigned long long y = *(const unsigned long long *)b;
    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
}

static void report(const char *name, unsigned long long *samples, int n) {
    qsort(samples, (size_t)n, sizeof(samples[0]), cmp_ull);
    unsigned long long median = samples[n / 2];
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += (double)samples[i];
    double mean = sum / (double)n;
    printf("BENCH %s %llu %.2f\n", name, median, mean);
}

static void bench_open_close(int iters, unsigned long long *samples) {
    for (int i = 0; i < iters; i++) {
        unsigned long long t0 = now_ns();
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) {
            perror("open /dev/null");
            exit(1);
        }
        close(fd);
        samples[i] = now_ns() - t0;
    }
}

static void bench_mprotect(int iters, unsigned long long *samples) {
    void *buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    for (int i = 0; i < iters; i++) {
        unsigned long long t0 = now_ns();
        if (mprotect(buf, 4096, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect RX");
            exit(1);
        }
        if (mprotect(buf, 4096, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect RW");
            exit(1);
        }
        samples[i] = now_ns() - t0;
    }
    munmap(buf, 4096);
}

static void bench_socket_connect(int iters, unsigned long long *samples) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        exit(1);
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    for (int i = 0; i < iters; i++) {
        unsigned long long t0 = now_ns();
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            perror("connect");
            exit(1);
        }
        samples[i] = now_ns() - t0;
    }
    close(fd);
}

static void bench_fork_exec(int iters, unsigned long long *samples) {
    for (int i = 0; i < iters; i++) {
        unsigned long long t0 = now_ns();
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            exit(1);
        }
        if (pid == 0) {
            execl("/bin/true", "true", (char *)NULL);
            _exit(127);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            exit(1);
        }
        samples[i] = now_ns() - t0;
    }
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 2000;
    int exec_iters = argc > 2 ? atoi(argv[2]) : 100;
    if (iters <= 0 || exec_iters <= 0) {
        fprintf(stderr, "invalid iteration counts %d %d\n", iters, exec_iters);
        return 2;
    }
    unsigned long long *samples = calloc((size_t)iters, sizeof(samples[0]));
    if (!samples) {
        perror("calloc");
        return 1;
    }

    bench_open_close(iters, samples);
    report("open_close_benign", samples, iters);

    bench_mprotect(iters, samples);
    report("mprotect_rw_rx", samples, iters);

    bench_socket_connect(iters, samples);
    report("socket_connect_lo", samples, iters);

    unsigned long long *exec_samples = calloc((size_t)exec_iters, sizeof(exec_samples[0]));
    if (!exec_samples) {
        perror("calloc");
        return 1;
    }
    bench_fork_exec(exec_iters, exec_samples);
    report("fork_exec_true", exec_samples, exec_iters);

    free(exec_samples);
    free(samples);
    return 0;
}
EOF

echo "[setup] Compiling microbenchmark with ${CC}..."
"${CC}" -O2 -Wall -o "${TMPDIR}/bench_syscalls" "${TMPDIR}/bench_syscalls.c"

run_bench_binary() {
    local out="$1"
    "${TMPDIR}/bench_syscalls" "${ITERS}" "${EXEC_ITERS}" > "${out}"
}

wait_for_serve() {
    local pid="$1" pin="$2"
    local ready=0
    for _ in $(seq 1 100); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            return 1
        fi
        if "${BIN}" sys-stats --pin-dir "${pin}" --json >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.1
    done
    [[ "${ready}" -eq 1 ]] || return 1
    if grep -qw bpf /sys/kernel/security/lsm 2>/dev/null; then
        local lsm_ready=0 payload=""
        for _ in $(seq 1 100); do
            if ! kill -0 "${pid}" 2>/dev/null; then
                return 1
            fi
            payload="$("${BIN}" sys-stats --pin-dir "${pin}" --json 2>/dev/null || true)"
            if [[ -n "${payload}" ]]; then
                if command -v jq >/dev/null 2>&1; then
                    if [[ "$(printf '%s' "${payload}" | jq -r '.lsm_attached // false' 2>/dev/null)" == "true" ]]; then
                        lsm_ready=1
                        break
                    fi
                elif printf '%s' "${payload}" | grep -qE '"lsm_attached"[[:space:]]*:[[:space:]]*true'; then
                    lsm_ready=1
                    break
                fi
            fi
            sleep 0.1
        done
        [[ "${lsm_ready}" -eq 1 ]] || return 1
    fi
    return 0
}

stop_serve() {
    if [[ -n "${SERVE_PID}" ]] && kill -0 "${SERVE_PID}" 2>/dev/null; then
        kill -TERM "${SERVE_PID}" 2>/dev/null || true
        wait "${SERVE_PID}" 2>/dev/null || true
    fi
    SERVE_PID=""
}

run_attached() {
    local tag="$1" stride="$2" out="$3" stats_out="$4" fast_filter="${5:-false}"
    rm -rf "${PIN_DIR}" 2>/dev/null || true
    mkdir -p "${PIN_DIR}"
    "${BIN}" sys-serve \
        --weights "${MODEL}" \
        --enforce audit \
        --eval-stride "${stride}" \
        --fast-filter="${fast_filter}" \
        --pin-dir "${PIN_DIR}" \
        --json > "${TMPDIR}/${tag}.events.jsonl" 2> "${TMPDIR}/${tag}.serve.log" &
    SERVE_PID=$!
    if ! wait_for_serve "${SERVE_PID}" "${PIN_DIR}"; then
        echo "--- sys-serve log (${tag}) ---" >&2
        cat "${TMPDIR}/${tag}.serve.log" >&2 || true
        fail "sys-serve failed to become ready for ${tag}"
    fi
    run_bench_binary "${out}"
    sleep 0.3
    "${BIN}" sys-stats --pin-dir "${PIN_DIR}" --json > "${stats_out}" 2>/dev/null || \
        fail "sys-stats failed for ${tag}"
    stop_serve
    rm -rf "${PIN_DIR}" 2>/dev/null || true
}

echo "[1/3] Baseline (no syn4ps3 sys attached)..."
run_bench_binary "${TMPDIR}/baseline.out"

echo "[2/4] audit (eval-stride=1)..."
run_attached stride1 1 "${TMPDIR}/stride1.out" "${TMPDIR}/stride1.stats.json" false

echo "[3/4] audit (eval-stride=4)..."
run_attached stride4 4 "${TMPDIR}/stride4.out" "${TMPDIR}/stride4.stats.json" false

echo "[4/4] fast-filter=false vs fast-filter=true (eval-stride=1)..."
run_attached ff_off 1 "${TMPDIR}/ff_off.out" "${TMPDIR}/ff_off.stats.json" false
run_attached ff_on 1 "${TMPDIR}/ff_on.out" "${TMPDIR}/ff_on.stats.json" true

echo
echo "=== Per-syscall latency (ns/op, median / mean) ==="
printf '%-20s %18s %18s %18s\n' "benchmark" "baseline" "audit(stride=1)" "audit(stride=4)"
printf '%-20s %18s %18s %18s\n' "--------------------" "------------------" "------------------" "------------------"
printf '%-20s %18s %18s %18s\n' "(format: median/mean)" "(ns/op)" "(ns/op)" "(ns/op)"

for bench in open_close_benign mprotect_rw_rx socket_connect_lo fork_exec_true; do
    b_line="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3"/"$4}' "${TMPDIR}/baseline.out")"
    s1_line="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3"/"$4}' "${TMPDIR}/stride1.out")"
    s4_line="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3"/"$4}' "${TMPDIR}/stride4.out")"
    [[ -n "${b_line}" && -n "${s1_line}" && -n "${s4_line}" ]] || fail "missing benchmark result for ${bench}"
    printf '%-20s %18s %18s %18s\n' "${bench}" "${b_line}" "${s1_line}" "${s4_line}"
done

echo
echo "=== Delta overhead vs baseline (median ns/op) ==="
printf '%-20s %16s %16s\n' "benchmark" "stride=1" "stride=4"
printf '%-20s %16s %16s\n' "--------------------" "----------------" "----------------"
for bench in open_close_benign mprotect_rw_rx socket_connect_lo fork_exec_true; do
    b_med="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3}' "${TMPDIR}/baseline.out")"
    s1_med="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3}' "${TMPDIR}/stride1.out")"
    s4_med="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3}' "${TMPDIR}/stride4.out")"
    d1="$(awk -v b="${b_med}" -v x="${s1_med}" 'BEGIN { printf "%+.1f", (x - b) }')"
    d4="$(awk -v b="${b_med}" -v x="${s4_med}" 'BEGIN { printf "%+.1f", (x - b) }')"
    printf '%-20s %16s %16s\n' "${bench}" "${d1}" "${d4}"
done

echo
echo "=== Runtime stats ==="
printf '%-20s %14s %14s %14s %14s\n' "config" "events_total" "eval_count" "ring_drop" "reentrant_skip"
printf '%-20s %14s %14s %14s %14s\n' "--------------------" "--------------" "--------------" "--------------" "--------------"
for spec in "audit(stride=1):stride1" "audit(stride=4):stride4" "fast-filter=false:ff_off" "fast-filter=true:ff_on"; do
    label="${spec%%:*}"
    tag="${spec##*:}"
    payload="$(cat "${TMPDIR}/${tag}.stats.json")"
    ev="$(json_field "${payload}" events_total)"
    ec="$(json_field "${payload}" eval_count)"
    rd="$(json_field "${payload}" ring_drop)"
    rs="$(json_field "${payload}" reentrant_skip)"
    printf '%-20s %14s %14s %14s %14s\n' "${label}" "${ev}" "${ec}" "${rd}" "${rs}"
done

echo
echo "=== Fast-filter comparison (median ns/op) ==="
printf '%-20s %14s %14s %14s %14s\n' "benchmark" "ff=false" "ff=true" "speedup" "skip_delta"
printf '%-20s %14s %14s %14s %14s\n' "--------------------" "--------------" "--------------" "--------------" "--------------"
ff_off_skip="$(json_field "$(cat "${TMPDIR}/ff_off.stats.json")" fast_filter_skip)"
ff_on_skip="$(json_field "$(cat "${TMPDIR}/ff_on.stats.json")" fast_filter_skip)"
ff_off_skip="${ff_off_skip:-0}"
ff_on_skip="${ff_on_skip:-0}"
skip_delta="$(awk -v a="${ff_off_skip}" -v b="${ff_on_skip}" 'BEGIN { printf "%d", b - a }')"
for bench in socket_connect_lo mprotect_rw_rx; do
    off_med="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3}' "${TMPDIR}/ff_off.out")"
    on_med="$(awk -v b="${bench}" '$1=="BENCH" && $2==b {print $3}' "${TMPDIR}/ff_on.out")"
    [[ -n "${off_med}" && -n "${on_med}" ]] || fail "missing benchmark result for ${bench}"
    speedup="$(awk -v o="${off_med}" -v n="${on_med}" 'BEGIN { if (n > 0) printf "%.2fx", o / n; else printf "n/a" }')"
    printf '%-20s %14s %14s %14s %14s\n' "${bench}" "${off_med}" "${on_med}" "${speedup}" "${skip_delta}"
done
echo "fast_filter_skip: ff=false=${ff_off_skip} ff=true=${ff_on_skip}"

echo
echo "Benchmark complete."
