#!/usr/bin/env bash
# Real-workload + adversarial replay corpus builder for syn4ps3 sys.
# Captures 64-D feature vectors emitted by the sys recorder in an isolated
# cgroup, across benign workloads (class 0) and classes 2..7 probes, and merges
# them into a clean numeric CSV: f0,...,f63,label
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/eval_sys_corpus.sh must be run as root (e.g. sudo ./scripts/eval_sys_corpus.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
MODEL="${MODEL:-${ROOT_DIR}/testdata/v2_sys_model.json}"
OUT_CSV="${OUT_CSV:-/tmp/syn4ps3-real-corpus.csv}"
CG="/sys/fs/cgroup/syn4ps3_corpus_$$"
WORK="$(mktemp -d /tmp/syn4ps3-corpus.XXXXXX)"
chmod 0700 "${WORK}"
PIN_BASE="/sys/fs/bpf/syn4ps3_corpus_$$"
REC_PID=""
REC_PIN=""
TOTAL_ROWS=0

[[ -x "${BIN}" ]] || { echo "error: ${BIN} not found; run 'make build' first" >&2; exit 1; }
[[ -f "${MODEL}" ]] || { echo "error: ${MODEL} not found" >&2; exit 1; }

cleanup() {
    local rc=$?
    if [[ -n "${REC_PID}" ]] && kill -0 "${REC_PID}" 2>/dev/null; then
        kill -INT "${REC_PID}" 2>/dev/null || true
        wait "${REC_PID}" 2>/dev/null || true
    fi
    REC_PID=""
    [[ -n "${REC_PIN}" ]] && rm -rf "${REC_PIN}" 2>/dev/null || true
    rm -rf "${PIN_BASE}" 2>/dev/null || true
    if [[ -d "${CG}" ]]; then
        local pids
        pids="$(cat "${CG}/cgroup.procs" 2>/dev/null || true)"
        for p in ${pids}; do
            echo "${p}" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
        done
        rmdir "${CG}" 2>/dev/null || true
    fi
    rm -rf "${WORK}" 2>/dev/null || true
    exit "${rc}"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

CC="${CC:-cc}"
command -v "${CC}" >/dev/null 2>&1 || CC="clang"
command -v "${CC}" >/dev/null 2>&1 || fail "no C compiler (cc/clang) found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"

if [[ ! -d /sys/fs/cgroup ]]; then
    fail "cgroup v2 filesystem not mounted at /sys/fs/cgroup"
fi
mkdir -p "${CG}"
[[ -f "${CG}/cgroup.procs" ]] || fail "failed to create cgroup ${CG}"

# Run a command inside the isolated cgroup.
in_cg() {
    bash -c 'echo $$ > "$1"; shift; exec "$@"' _ "${CG}/cgroup.procs" "$@"
}

start_recorder() {
    local label="$1" out="$2"
    REC_PIN="${PIN_BASE}/pin_label${label}"
    rm -rf "${REC_PIN}"
    mkdir -p "${REC_PIN}"
    "${BIN}" sys-record \
        --weights "${MODEL}" \
        --out "${out}" \
        --label "${label}" \
        --filter-cgroup "${CG}" \
        --duration 60s \
        --max-samples 500 \
        --pin-dir "${REC_PIN}" > "${WORK}/rec_label${label}.log" 2>&1 &
    REC_PID=$!
    # Wait up to 15s for the pinned sys_samples_rb map to appear, failing if
    # the recorder exits early; then let WatchSamples become active.
    local ready=0
    for _ in $(seq 1 150); do
        if ! kill -0 "${REC_PID}" 2>/dev/null; then
            cat "${WORK}/rec_label${label}.log" >&2 || true
            fail "sys-record (label=${label}) exited before probes ran"
        fi
        if [[ -e "${REC_PIN}/sys_samples_rb" ]]; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [[ "${ready}" -ne 1 ]]; then
        cat "${WORK}/rec_label${label}.log" >&2 || true
        fail "sys-record (label=${label}) did not pin sys_samples_rb within 15s"
    fi
    sleep 0.3
}

stop_recorder() {
    local label="$1" out="$2"
    if [[ -n "${REC_PID}" ]] && kill -0 "${REC_PID}" 2>/dev/null; then
        # Let the BPF ringbuf reader drain queued samples from fast probes.
        sleep 0.4
        kill -INT "${REC_PID}" 2>/dev/null || true
        wait "${REC_PID}" 2>/dev/null || true
    fi
    REC_PID=""
    cat "${WORK}/rec_label${label}.log" >&2 || true
    [[ -f "${out}" ]] || fail "sys-record (label=${label}) did not produce ${out}"
    local rows
    rows="$(awk -F',' -v l="${label}" 'NR>1 && $65==l {c++} END {print c+0}' "${out}" 2>/dev/null || echo 0)"
    if [[ "${rows}" -eq 0 ]]; then
        echo "WARNING: phase label=${label} captured ZERO rows in ${out}" >&2
    fi
    rm -rf "${REC_PIN}" 2>/dev/null || true
    REC_PIN=""
}

# ---------------------------------------------------------------------------
# Phase 0: real noisy benign workloads (label=0)
# ---------------------------------------------------------------------------
cat > "${WORK}/benign_hello.c" <<'EOF'
#include <stdio.h>
int main(void) {
    unsigned long acc = 0;
    for (int i = 0; i < 20000; i++) acc += (unsigned long)i * 31UL;
    printf("%lu\n", acc);
    return 0;
}
EOF

cat > "${WORK}/benign_wx.c" <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
    long ps = sysconf(_SC_PAGESIZE);
    for (int i = 0; i < 20; i++) {
        void *p = mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return 1;
        memset(p, 0xc3, (size_t)ps);
        if (mprotect(p, (size_t)ps, PROT_READ | PROT_EXEC) != 0) return 1;
        if (mprotect(p, (size_t)ps, PROT_READ | PROT_WRITE) != 0) return 1;
        munmap(p, (size_t)ps);
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/benign_wx" "${WORK}/benign_wx.c"

cat > "${WORK}/benign_tcp.c" <<'EOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 1;
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    a.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&a, sizeof(a)) != 0) return 1;
    socklen_t alen = sizeof(a);
    if (getsockname(srv, (struct sockaddr *)&a, &alen) != 0) return 1;
    if (listen(srv, 64) != 0) return 1;
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        for (int i = 0; i < 50; i++) {
            int c = accept(srv, NULL, NULL);
            if (c >= 0) { char b[16]; (void)!read(c, b, sizeof(b)); close(c); }
        }
        _exit(0);
    }
    for (int i = 0; i < 50; i++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0) return 1;
        if (connect(c, (struct sockaddr *)&a, sizeof(a)) == 0) {
            (void)!write(c, "hi", 2);
        }
        close(c);
    }
    close(srv);
    waitpid(child, NULL, 0);
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/benign_tcp" "${WORK}/benign_tcp.c"

echo "[phase 0] benign workloads (label=0)..."
start_recorder 0 "${WORK}/phase0.csv"
in_cg "${CC}" -O2 -o "${WORK}/benign_hello" "${WORK}/benign_hello.c"
in_cg "${WORK}/benign_hello" >/dev/null
in_cg "${WORK}/benign_wx"
in_cg python3 -c 'import hashlib,json,zlib
data={"k":[i for i in range(256)],"s":"syn4ps3-benign"}
blob=json.dumps(data).encode()
for _ in range(200):
    z=zlib.compress(blob); blob=zlib.decompress(z)
    hashlib.sha256(blob).hexdigest()'
in_cg "${WORK}/benign_tcp"
mkdir -p "${WORK}/io_src/sub"
for i in $(seq 1 30); do
    printf 'benign file payload %s\n' "${i}" > "${WORK}/io_src/sub/f${i}.txt"
done
in_cg bash -c 'set -e; find "$1" -type f >/dev/null; tar -cf "$2" -C "$1" .; gzip -f "$2"; ls -l "$1" >/dev/null' _ "${WORK}/io_src" "${WORK}/io.tar"
stop_recorder 0 "${WORK}/phase0.csv"

# ---------------------------------------------------------------------------
# Phase 1: priv_escalation (label=1)
# ---------------------------------------------------------------------------
# Runs as root inside the isolated cgroup. The parent drops its real/effective
# UID/GID to 65534 while keeping saved-set 0, then forks children so each
# child's ps->start_euid=65534 / start_caps=0; the children then escalate back
# to UID 0, producing genuine cred_drift / setuid priv_escalation vectors.
cat > "${WORK}/probe_privesc.c" <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    const uid_t nobody = 65534;
    const int rounds = 2;
    const int children = 12;
    const int loops = 3;
    for (int r = 0; r < rounds; r++) {
        if (setresgid(nobody, nobody, 0) != 0) return 1;
        if (setresuid(nobody, nobody, 0) != 0) return 1;
        for (int i = 0; i < children; i++) {
            pid_t pid = fork();
            if (pid < 0) return 1;
            if (pid == 0) {
                if (setresgid(0, 0, 0) != 0) _exit(1);
                for (int k = 0; k < loops; k++) {
                    if (k > 0) {
                        if (setresuid(nobody, nobody, 0) != 0) _exit(1);
                    }
                    if (setresuid(0, 0, 0) != 0) _exit(1);
                }
                _exit(0);
            }
            if (waitpid(pid, NULL, 0) < 0) return 1;
        }
        if (setresgid(0, 0, 0) != 0) return 1;
        if (setresuid(0, 0, 0) != 0) return 1;
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_privesc" "${WORK}/probe_privesc.c"

echo "[phase 1] priv_escalation probe (label=1)..."
start_recorder 1 "${WORK}/phase1.csv"
in_cg "${WORK}/probe_privesc" || true
stop_recorder 1 "${WORK}/phase1.csv"

# ---------------------------------------------------------------------------
# Phase 2: mem_corruption (label=2)
# ---------------------------------------------------------------------------
cat > "${WORK}/probe_mem.c" <<'EOF'
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
static sigjmp_buf jb;
static volatile sig_atomic_t caught;
static void segv_handler(int sig) {
    caught = sig;
    siglongjmp(jb, 1);
}
int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = segv_handler;
    sa.sa_flags = SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    long ps = sysconf(_SC_PAGESIZE);
    for (int i = 0; i < 40; i++) {
        /* repeated mmap(RWX) + mprotect RW->RX */
        void *p = mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return 1;
        memset(p, 0x90, (size_t)ps);
        mprotect(p, (size_t)ps, PROT_READ | PROT_WRITE);
        mprotect(p, (size_t)ps, PROT_READ | PROT_EXEC);
        munmap(p, (size_t)ps);
        /* self-caught SIGSEGV via PROT_NONE page */
        void *none = mmap(NULL, (size_t)ps, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (none != MAP_FAILED) {
            if (sigsetjmp(jb, 1) == 0) {
                volatile char *bad = (volatile char *)none;
                (void)*bad;
            }
            munmap(none, (size_t)ps);
        }
        /* self-caught SIGABRT */
        if (sigsetjmp(jb, 1) == 0) {
            raise(SIGABRT);
        }
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_mem" "${WORK}/probe_mem.c"

echo "[phase 2] mem_corruption probe (label=2)..."
start_recorder 2 "${WORK}/phase2.csv"
in_cg "${WORK}/probe_mem" || true
stop_recorder 2 "${WORK}/phase2.csv"

# ---------------------------------------------------------------------------
# Phase 3: fileless_exec probe (label=4)
# ---------------------------------------------------------------------------
cat > "${WORK}/probe_fileless.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/memfd.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int memfd_new(const char *name) {
#ifdef __NR_memfd_create
    return (int)syscall(__NR_memfd_create, name, 0);
#else
    return -1;
#endif
}
int main(void) {
    const char script[] = "#!/bin/sh\nexit 0\n";
    long ps = sysconf(_SC_PAGESIZE);
    for (int i = 0; i < 8; i++) {
        pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            int fd = memfd_new("syn_probe");
            if (fd < 0) _exit(1);
            if (write(fd, script, sizeof(script) - 1) < 0) _exit(1);
            /* clear CLOEXEC semantics for script interpreter */
            int fl = fcntl(fd, F_GETFD);
            if (fl >= 0) fcntl(fd, F_SETFD, fl & ~FD_CLOEXEC);
            void *p = mmap(NULL, (size_t)ps, PROT_READ, MAP_SHARED, fd, 0);
            if (p != MAP_FAILED) {
                mprotect(p, (size_t)ps, PROT_READ | PROT_EXEC);
                munmap(p, (size_t)ps);
            }
            lseek(fd, 0, SEEK_SET);
            char *argv[] = { (char *)"syn_probe", NULL };
            char *envp[] = { NULL };
#ifdef __NR_execveat
            syscall(__NR_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
#endif
            fexecve(fd, argv, envp);
            _exit(127);
        }
        int st = 0;
        waitpid(child, &st, 0);
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_fileless" "${WORK}/probe_fileless.c"

echo "[phase 3] fileless_exec probe (label=4)..."
start_recorder 4 "${WORK}/phase4.csv"
in_cg "${WORK}/probe_fileless" || true
stop_recorder 4 "${WORK}/phase4.csv"

# ---------------------------------------------------------------------------
# Phase 4: code_injection probe (label=3)
# ---------------------------------------------------------------------------
cat > "${WORK}/probe_inject.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile char target_byte = 0;
int main(void) {
    int verified = 0;
    for (int i = 0; i < 10; i++) {
        int to_child[2], to_parent[2];
        if (pipe(to_child) != 0 || pipe(to_parent) != 0) return 1;
        pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            close(to_child[1]);
            close(to_parent[0]);
            void *addr = (void *)&target_byte;
            (void)!write(to_parent[1], &addr, sizeof(addr));
            char c;
            while (read(to_child[0], &c, 1) > 0) {
                target_byte = 0;
            }
            _exit(0);
        }
        close(to_child[0]);
        close(to_parent[1]);
        void *addr = NULL;
        if (read(to_parent[0], &addr, sizeof(addr)) != sizeof(addr)) return 1;
        if (ptrace(PTRACE_ATTACH, child, NULL, NULL) == 0) {
            int st = 0;
            waitpid(child, &st, 0);
            errno = 0;
            (void)ptrace(PTRACE_PEEKDATA, child, addr, NULL);
            (void)ptrace(PTRACE_DETACH, child, NULL, NULL);
        }
        unsigned char val = 0x41;
        struct iovec local = { .iov_base = &val, .iov_len = sizeof(val) };
        struct iovec remote = { .iov_base = addr, .iov_len = sizeof(val) };
        ssize_t n = process_vm_writev(child, &local, 1, &remote, 1, 0);
        if (n == (ssize_t)sizeof(val)) verified++;
        char c = 'x';
        (void)!write(to_child[1], &c, 1);
        close(to_child[1]);
        waitpid(child, NULL, 0);
        close(to_parent[0]);
    }
    return verified > 0 ? 0 : 1;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_inject" "${WORK}/probe_inject.c"

echo "[phase 4] code_injection probe (label=3)..."
start_recorder 3 "${WORK}/phase3.csv"
in_cg "${WORK}/probe_inject" || true
stop_recorder 3 "${WORK}/phase3.csv"

# ---------------------------------------------------------------------------
# Phase 5: container_escape (label=5)
# ---------------------------------------------------------------------------
cat > "${WORK}/probe_escape.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    for (int i = 0; i < 6; i++) {
        pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            (void)unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS);
            int fd = open("/proc/self/ns/uts", O_RDONLY);
            if (fd >= 0) {
                (void)setns(fd, 0);
                close(fd);
            }
            int pidfd = open("/proc/self/ns/pid", O_RDONLY);
            if (pidfd >= 0) {
                (void)setns(pidfd, CLONE_NEWPID);
                close(pidfd);
            }
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_escape" "${WORK}/probe_escape.c"

echo "[phase 5] container_escape probe (label=5)..."
start_recorder 5 "${WORK}/phase5.csv"
in_cg "${WORK}/probe_escape" || true
stop_recorder 5 "${WORK}/phase5.csv"

# ---------------------------------------------------------------------------
# Phase 6: kernel_tamper (label=6)
# ---------------------------------------------------------------------------
cat > "${WORK}/probe_kernel.c" <<'EOF'
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <linux/io_uring.h>
#include <linux/userfaultfd.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    union bpf_attr attr;
    for (int i = 0; i < 30; i++) {
        memset(&attr, 0, sizeof(attr));
        /* invalid prog load attr: should fail with EFAULT/EINVAL but hit sys_enter_bpf */
        attr.prog_type = 9999;
        attr.insn_cnt = 1;
        attr.insns = (uint64_t)0xdeadbeefUL;
        attr.license = (uint64_t)0xdeadbeefUL;
        (void)syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
        memset(&attr, 0, sizeof(attr));
        (void)syscall(__NR_bpf, 0xdead, &attr, sizeof(attr));
        (void)syscall(__NR_io_uring_setup, 2, (void *)0xdeadbeefUL);
#ifdef __NR_userfaultfd
        (void)syscall(__NR_userfaultfd, 0);
#endif
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_kernel" "${WORK}/probe_kernel.c"

echo "[phase 6] kernel_tamper probe (label=6)..."
start_recorder 6 "${WORK}/phase6.csv"
in_cg "${WORK}/probe_kernel" || true
stop_recorder 6 "${WORK}/phase6.csv"

# ---------------------------------------------------------------------------
# Phase 7: cred_exfil_shell (label=7)
# ---------------------------------------------------------------------------
cat > "${WORK}/probe_cred.c" <<'EOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void slurp(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    char buf[512];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) { }
    close(fd);
}
int main(int argc, char **argv) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    for (int i = 0; i < 20; i++) {
        if (i == 0) {
            for (int a = 1; a < argc; a++) slurp(argv[a]);
        }
        slurp("/etc/passwd");
        slurp("/etc/hosts");
        slurp("/proc/self/environ");
        for (int j = 0; j < 5; j++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) {
                (void)connect(fd, (struct sockaddr *)&addr, sizeof(addr));
                close(fd);
            }
        }
    }
    return 0;
}
EOF
"${CC}" -O2 -o "${WORK}/probe_cred" "${WORK}/probe_cred.c"
mkdir -p "${WORK}/etc"
: > "${WORK}/etc/shadow"
: > "${WORK}/etc/sudoers"

echo "[phase 7] cred_exfil_shell probe (label=7)..."
start_recorder 7 "${WORK}/phase7.csv"
in_cg "${WORK}/probe_cred" "${WORK}/etc/shadow" "${WORK}/etc/sudoers" || true
stop_recorder 7 "${WORK}/phase7.csv"

# ---------------------------------------------------------------------------
# Merge phases into clean numeric CSV
# ---------------------------------------------------------------------------
HEADER="$(printf 'f%s,' $(seq 0 63))label"
TMP_MERGE="${WORK}/merged.csv"
printf '%s\n' "${HEADER}" > "${TMP_MERGE}"
for f in "${WORK}"/phase0.csv "${WORK}"/phase1.csv "${WORK}"/phase2.csv "${WORK}"/phase3.csv "${WORK}"/phase4.csv "${WORK}"/phase5.csv "${WORK}"/phase6.csv "${WORK}"/phase7.csv; do
    if [[ -f "${f}" ]]; then
        tail -n +2 "${f}" | awk -F',' '
        {
            lbl = $65
            if (lbl == 0) { print; next }
            keep = 0
            if (lbl == 1 && ($1 > -40 || $2 > -40 || $3 > -40 || $4 > -40)) keep = 1
            if (lbl == 2 && ($17 > -40 || $18 > -40 || $20 > -40 || $25 > -40)) keep = 1
            if (lbl == 3 && $23 > -40) keep = 1
            if (lbl == 4 && ($21 > -40 || $14 > 0)) keep = 1
            if (lbl == 5 && $6 > -40) keep = 1
            if (lbl == 6 && ($28 > -40 || $24 > -40)) keep = 1
            if (lbl == 7 && ($27 > -40 || $30 > -40)) keep = 1
            if (keep) print
        }' >> "${TMP_MERGE}"
    fi
done
# Validate every data row is strictly numeric with 65 fields.
awk -F',' 'NR==1 { next }
{
    if (NF != 65) { print "bad field count at line " NR > "/dev/stderr"; exit 1 }
    for (i = 1; i <= 65; i++) {
        if ($i !~ /^-?[0-9]+$/) { print "non-numeric field at line " NR > "/dev/stderr"; exit 1 }
    }
}' "${TMP_MERGE}"
cp "${TMP_MERGE}" "${OUT_CSV}"

echo
echo "=== Captured rows per class ==="
printf '%-22s %8s\n' "class" "rows"
printf '%-22s %8s\n' "----------------------" "--------"
for spec in "0:benign_sys" "1:priv_escalation" "2:mem_corruption" "3:code_injection" "4:fileless_exec" "5:container_escape" "6:kernel_tamper" "7:cred_exfil_shell"; do
    label="${spec%%:*}"
    name="${spec##*:}"
    rows="$(awk -F',' -v l="${label}" 'NR>1 && $65==l {c++} END {print c+0}' "${OUT_CSV}")"
    TOTAL_ROWS=$((TOTAL_ROWS + rows))
    printf '%-22s %8s\n' "${name}" "${rows}"
done
printf '%-22s %8s\n' "TOTAL" "${TOTAL_ROWS}"
echo "wrote ${OUT_CSV} (${TOTAL_ROWS} rows)"
