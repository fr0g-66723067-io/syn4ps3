#!/usr/bin/env bash
# Independent blind evaluation benchmark for syn4ps3 sys.
#
# Runs completely off-the-shelf benign workloads that never appeared in
# scripts/eval_sys_corpus.sh plus out-of-distribution attack simulations
# (memfd fileless exec, CLI unshare escape, service->shell cred-exfil chain,
# python ptrace, raw io_uring async openat+connect). Also soaks the live
# autopilot promotion controller and
# proves durable HTTP alert-sink delivery with an ephemeral NDJSON collector.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: scripts/eval_sys_blind.sh must be run as root (e.g. sudo ./scripts/eval_sys_blind.sh)" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${ROOT_DIR}/bin/syn4ps3"
MODEL="${MODEL:-${ROOT_DIR}/testdata/v2_sys_model.json}"
if [[ ! -x "${BIN}" ]]; then
    echo "error: ${BIN} not found; run 'make build' first" >&2
    exit 1
fi
if [[ ! -f "${MODEL}" ]]; then
    echo "error: ${MODEL} not found" >&2
    exit 1
fi
command -v python3 >/dev/null 2>&1 || { echo "error: python3 not found" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "error: curl not found" >&2; exit 1; }

if [[ ! -d /sys/fs/cgroup ]]; then
    echo "error: cgroup v2 filesystem not mounted at /sys/fs/cgroup" >&2
    exit 1
fi

CG="/sys/fs/cgroup/syn4ps3_blind_$$"
PIN_DIR="/sys/fs/bpf/syn4ps3_blind_$$"
PIN_DIR2="${PIN_DIR}_attack"
WORK="$(mktemp -d /tmp/syn4ps3-blind.XXXXXX)"
chmod 0700 "${WORK}"

SINK_PID=""
SERVE_PID=""

pick_port() {
    python3 -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()'
}

SINK_PORT="${SINK_PORT:-$(pick_port)}"
METRICS_PORT="${METRICS_PORT:-$(pick_port)}"
METRICS_PORT2="${METRICS_PORT2:-$(pick_port)}"

cleanup() {
    local rc=$?
    if [[ -n "${SERVE_PID}" ]] && kill -0 "${SERVE_PID}" 2>/dev/null; then
        kill -TERM "${SERVE_PID}" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "${SERVE_PID}" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "${SERVE_PID}" 2>/dev/null || true
        wait "${SERVE_PID}" 2>/dev/null || true
    fi
    SERVE_PID=""
    if [[ -n "${SINK_PID}" ]] && kill -0 "${SINK_PID}" 2>/dev/null; then
        kill -TERM "${SINK_PID}" 2>/dev/null || true
        wait "${SINK_PID}" 2>/dev/null || true
    fi
    SINK_PID=""
    if [[ -d "${CG}" ]]; then
        local pids
        pids="$(cat "${CG}/cgroup.procs" 2>/dev/null || true)"
        for p in ${pids}; do
            echo "${p}" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
        done
        rmdir "${CG}" 2>/dev/null || true
    fi
    rm -rf "${PIN_DIR}" "${PIN_DIR2}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        echo "--- benign sys-serve stderr (tail) ---" >&2
        tail -n 40 "${WORK}/benign_serve.err" >&2 || true
        echo "--- attack sys-serve stderr (tail) ---" >&2
        tail -n 40 "${WORK}/attack_serve.err" >&2 || true
        echo "--- alert sink log (tail) ---" >&2
        tail -n 20 "${WORK}/sink.log" >&2 || true
    fi
    rm -rf "${WORK}"
    exit "${rc}"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

in_cg() {
    bash -c 'echo $$ > "$1"; shift; exec "$@"' _ "${CG}/cgroup.procs" "$@"
}

wait_port() {
    local port="$1"
    local i
    for i in $(seq 1 100); do
        if python3 -c 'import socket, sys
s = socket.socket()
s.settimeout(0.2)
rc = s.connect_ex(("127.0.0.1", int(sys.argv[1])))
s.close()
sys.exit(0 if rc == 0 else 1)' "${port}" 2>/dev/null; then
            return 0
        fi
        if [[ -n "${SINK_PID}" ]] && ! kill -0 "${SINK_PID}" 2>/dev/null; then
            return 1
        fi
        sleep 0.1
    done
    return 1
}

wait_serve_ready() {
    local pin="$1" pid="$2"
    local i
    for i in $(seq 1 100); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            return 1
        fi
        if [[ -e "${pin}/sys_ctrl_map" ]]; then
            sleep 0.2
            return 0
        fi
        sleep 0.1
    done
    return 1
}

stop_serve() {
    local pid="$1"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "${pid}" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
    fi
}

metric_val() {
    local file="$1" name="$2"
    if [[ ! -f "${file}" ]]; then
        echo 0
        return
    fi
    awk -v n="${name}" '
        /^#/ { next }
        {
            k = $1
            sub(/\{.*/, "", k)
            if (k == n) sum += $2
        }
        END { printf "%.0f\n", sum + 0 }
    ' "${file}"
}

count_alert_lines() {
    local f="$1"
    local cg_id="${2:-}"
    if [[ ! -f "${f}" ]]; then
        echo 0
        return
    fi
    python3 - "${f}" "${cg_id}" <<'PY'
import json, sys
n = 0
cg_id = sys.argv[2].strip()
with open(sys.argv[1], errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if cg_id:
            try:
                if int(((rec.get("syn4ps3") or {}).get("cgroup_id"))) != int(cg_id):
                    continue
            except Exception:
                continue
        ev = rec.get("event") or {}
        act = ev.get("action")
        if act is None:
            act = rec.get("action")
        if act in ("audit_alert", "lsm_deny", "sig_stop", "sig_kill"):
            n += 1
print(n)
PY
}

count_cg_events() {
    local f="$1"
    local cg_id="$2"
    if [[ ! -f "${f}" ]]; then
        echo 0
        return
    fi
    python3 - "${f}" "${cg_id}" <<'PY'
import json, sys
n = 0
cg_id = int(sys.argv[2])
with open(sys.argv[1], errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        try:
            if int(((rec.get("syn4ps3") or {}).get("cgroup_id"))) == cg_id:
                n += 1
        except Exception:
            continue
print(n)
PY
}

count_ecs_lines() {
    local f="$1"
    if [[ ! -f "${f}" ]]; then
        echo 0
        return
    fi
    python3 - "${f}" <<'PY'
import json, sys
n = 0
with open(sys.argv[1], errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if "ecs.version" in rec and "event" in rec:
            n += 1
print(n)
PY
}

echo "[setup] Creating cgroup ${CG}, bpffs pins ${PIN_DIR} + ${PIN_DIR2}, workdir ${WORK}"
mkdir -p "${CG}"
[[ -f "${CG}/cgroup.procs" ]] || fail "failed to create cgroup ${CG}"
CG_ID="$(stat -c %i "${CG}")"
echo "[setup] cgroup ${CG} id=${CG_ID}"
mkdir -p "${PIN_DIR}" "${PIN_DIR2}" "${WORK}/spool" "${WORK}/spool2" "${WORK}/etc"

# ---------------------------------------------------------------------------
# Ephemeral local HTTP NDJSON alert collector
# ---------------------------------------------------------------------------
cat > "${WORK}/sink.py" <<'PYSINK'
import http.server, sys, threading

port = int(sys.argv[1])
out = sys.argv[2]
lock = threading.Lock()

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        with lock:
            with open(out, "ab") as fh:
                for line in body.splitlines():
                    line = line.strip()
                    if line:
                        fh.write(line + b"\n")
                fh.flush()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass

class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

srv = Server(("127.0.0.1", port), Handler)
sys.stdout.write("READY\n")
sys.stdout.flush()
srv.serve_forever()
PYSINK

echo "[setup] Starting local HTTP alert sink on 127.0.0.1:${SINK_PORT}"
python3 -u "${WORK}/sink.py" "${SINK_PORT}" "${WORK}/sink_received.ndjson" \
    > "${WORK}/sink.log" 2>&1 &
SINK_PID=$!
wait_port "${SINK_PORT}" || fail "alert sink did not become ready on 127.0.0.1:${SINK_PORT}"

# ===========================================================================
# Part A: Blind off-the-shelf benign workloads + live autopilot soak
# ===========================================================================
echo "[A1] Starting sys-serve (audit-all ECS + autopilot soak 3s)..."
"${BIN}" sys-serve \
    --weights "${MODEL}" \
    --enforce audit \
    --audit-all \
    --scope-cgroup "${CG}" \
    --alert-format ecs \
    --alert-sink-url "http://127.0.0.1:${SINK_PORT}/alerts" \
    --alert-sink-format webhook \
    --alert-spool-dir "${WORK}/spool" \
    --autopilot \
    --autopilot-soak 3s \
    --metrics-listen "127.0.0.1:${METRICS_PORT}" \
    --pin-dir "${PIN_DIR}" \
    > "${WORK}/benign_events.ndjson" 2> "${WORK}/benign_serve.err" &
SERVE_PID=$!
wait_serve_ready "${PIN_DIR}" "${SERVE_PID}" || fail "timed out waiting for ${PIN_DIR}/sys_ctrl_map"

GO_BIN="$(command -v go || true)"
CC_BIN="${CC:-cc}"
command -v "${CC_BIN}" >/dev/null 2>&1 || CC_BIN="clang"
command -v "${CC_BIN}" >/dev/null 2>&1 || CC_BIN=""

echo "[A2] Blind benign workload 1/5: go test ./internal/wire"
if [[ -n "${GO_BIN}" ]]; then
    in_cg bash -c 'cd "$1" && "$2" test -count=1 ./internal/wire' _ "${ROOT_DIR}" "${GO_BIN}" \
        > "${WORK}/benign_go.out" 2> "${WORK}/benign_go.err" || \
        fail "go test benign workload failed: $(tail -n 5 "${WORK}/benign_go.err" 2>/dev/null)"
else
    fail "go toolchain not found for blind benign go test workload"
fi

echo "[A3] Blind benign workload 2/5: python sqlite3 + multiprocessing + json/hashlib"
cat > "${WORK}/benign_py.py" <<'PYBEN'
import hashlib, json, multiprocessing, sqlite3

def work(i):
    con = sqlite3.connect(":memory:")
    con.execute("create table t(x int, y text)")
    con.executemany("insert into t values (?, ?)", [(j, f"v{j}") for j in range(200)])
    rows = con.execute("select x, y from t where x % 7 = 0 order by x").fetchall()
    con.close()
    blob = json.dumps({"rows": rows, "i": i}).encode()
    return hashlib.sha256(blob).hexdigest()

if __name__ == "__main__":
    with multiprocessing.Pool(2) as pool:
        digests = pool.map(work, range(4))
    print(digests[0][:16])
PYBEN
in_cg python3 "${WORK}/benign_py.py" > "${WORK}/benign_py.out" 2> "${WORK}/benign_py.err" || \
    fail "python sqlite3/multiprocessing benign workload failed"

echo "[A4] Blind benign workload 3/5: openssl speed sha256 (or sha256sum 4 MiB fallback)"
if command -v openssl >/dev/null 2>&1; then
    in_cg openssl speed -seconds 1 sha256 > /dev/null 2>&1 || fail "openssl speed benign workload failed"
else
    dd if=/dev/urandom of="${WORK}/blind_4mib.bin" bs=1M count=4 status=none
    in_cg sha256sum "${WORK}/blind_4mib.bin" > /dev/null 2>&1 || fail "sha256sum benign workload failed"
fi

echo "[A5] Blind benign workload 4/5: git status + git log"
in_cg bash -c 'cd "$1" && git status --short && git log -n 20 --oneline' _ "${ROOT_DIR}" \
    > "${WORK}/benign_git.out" 2> "${WORK}/benign_git.err" || true

echo "[A6] Blind benign workload 5/5: local Python http.server + 10 loopback GETs"
cat > "${WORK}/benign_http.py" <<'PYHTTP'
import functools, http.server, sys, threading, urllib.request

directory = sys.argv[1]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
for _ in range(10):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
        resp.read()
srv.shutdown()
srv.server_close()
PYHTTP
in_cg python3 "${WORK}/benign_http.py" "${WORK}" > /dev/null 2>&1 || \
    fail "python http.server loopback benign workload failed"

echo "[A7] Waiting 4s for autopilot soak window (3s) and ringbuf drain..."
sleep 4

curl -sf --max-time 10 "http://127.0.0.1:${METRICS_PORT}/metrics" > "${WORK}/metrics1.txt" || \
    fail "failed to query benign metrics endpoint"

BENIGN_EVALS="$(count_cg_events "${WORK}/benign_events.ndjson" "${CG_ID}")"
BENIGN_ALERTS="$(count_alert_lines "${WORK}/benign_events.ndjson" "${CG_ID}")"

PROMOTIONS="$(metric_val "${WORK}/metrics1.txt" syn4ps3_sys_autopilot_promotions_total)"
AUTOPILOT_OK=0
if [[ "${PROMOTIONS}" -ge 1 ]]; then
    AUTOPILOT_OK=1
else
    CG_LIST="$("${BIN}" sys-cg-policy --pin-dir "${PIN_DIR}" --list --json 2>/dev/null || true)"
    if grep -qE '"enforce_mode"[[:space:]]*:[[:space:]]*1([^0-9]|$)' <<< "${CG_LIST}"; then
        AUTOPILOT_OK=1
        PROMOTIONS=1
    fi
fi

echo "[A8] Stopping benign sys-serve cleanly..."
stop_serve "${SERVE_PID}"
SERVE_PID=""

# ===========================================================================
# Part B: Blind out-of-distribution attack simulations + durable HTTP sink
# ===========================================================================
echo "[B1] Starting fresh sys-serve (audit ECS + webhook alert sink)..."
"${BIN}" sys-serve \
    --weights "${MODEL}" \
    --enforce audit \
    --scope-cgroup "${CG}" \
    --alert-format ecs \
    --alert-sink-url "http://127.0.0.1:${SINK_PORT}/alerts" \
    --alert-sink-format webhook \
    --alert-spool-dir "${WORK}/spool2" \
    --metrics-listen "127.0.0.1:${METRICS_PORT2}" \
    --pin-dir "${PIN_DIR2}" \
    > "${WORK}/attack_events.ndjson" 2> "${WORK}/attack_serve.err" &
SERVE_PID=$!
wait_serve_ready "${PIN_DIR2}" "${SERVE_PID}" || fail "timed out waiting for ${PIN_DIR2}/sys_ctrl_map"

ATK_PREV=0
ATK_DELTA=0
capture_delta() {
    local label="$1"
    sleep 0.8
    local now
    now="$(count_alert_lines "${WORK}/attack_events.ndjson" "${CG_ID}")"
    ATK_DELTA=$((now - ATK_PREV))
    ATK_PREV="${now}"
    echo "  ${label}: +${ATK_DELTA} alert(s)" >&2
}

echo "[B2] Blind OOD attack 1/5: python ctypes memfd_create + /proc/self/fd exec"
cat > "${WORK}/attack_memfd.py" <<'PYMEMFD'
import ctypes, os, platform

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
arch = platform.machine()
nr = 279 if arch in ("aarch64", "arm64") else 319
data = open("/bin/true", "rb").read()
fd = libc.syscall(nr, ctypes.c_char_p(b"blind_memfd"), ctypes.c_uint(0))
if fd < 0:
    raise OSError(ctypes.get_errno(), "memfd_create failed")
try:
    os.set_inheritable(fd, True)
except OSError:
    pass
os.write(fd, data)
os.lseek(fd, 0, os.SEEK_SET)
child = os.fork()
if child == 0:
    os.execve(f"/proc/self/fd/{fd}", ["memfd_true"], os.environ)
_, status = os.waitpid(child, 0)
if not os.WIFEXITED(status):
    raise SystemExit(1)
PYMEMFD
in_cg python3 "${WORK}/attack_memfd.py" > /dev/null 2>&1 || true
capture_delta "memfd fileless exec"; ATK1="${ATK_DELTA}"

echo "[B3] Blind OOD attack 2/5: CLI unshare --user --pid --fork --mount-proc"
if command -v unshare >/dev/null 2>&1; then
    in_cg unshare --user --pid --fork --mount-proc /bin/true > /dev/null 2>&1 || true
else
    in_cg python3 -c 'import ctypes, platform
libc = ctypes.CDLL(None, use_errno=True)
nr = 97 if platform.machine() in ("aarch64", "arm64") else 272
libc.syscall(nr, 0x10000000 | 0x20000000 | 0x00020000)' > /dev/null 2>&1 || true
fi
capture_delta "unshare namespace escape"; ATK2="${ATK_DELTA}"

echo "[B4] Blind OOD attack 3/5: nginx wrapper -> python3 -> etc/shadow + loopback socket"
printf 'root:BLIND_DUMMY_SHADOW:19000:0:99999:7:::\n' > "${WORK}/etc/shadow"
chmod 0600 "${WORK}/etc/shadow"

cat > "${WORK}/exfil_cmd.py" <<'PYEX'
import os, socket, time

shadow = os.environ.get("BLIND_SHADOW", "")
if shadow:
    try:
        with open(shadow, "rb") as fh:
            fh.read(4096)
    except OSError:
        pass

for _ in range(6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        s.connect(("127.0.0.1", 1))
    except OSError:
        pass
    s.close()
    time.sleep(0.05)
PYEX

cat > "${WORK}/nginx_wrap.c" <<'CEOF'
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    pid_t p = fork();
    if (p < 0) return 1;
    if (p == 0) {
        execlp("python3", "python3", argv[1], (char *)0);
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    return 0;
}
CEOF
if [[ -n "${CC_BIN}" ]]; then
    "${CC_BIN}" -O2 -o "${WORK}/nginx" "${WORK}/nginx_wrap.c" || fail "failed to compile nginx wrapper"
    in_cg env BLIND_SHADOW="${WORK}/etc/shadow" \
        "${WORK}/nginx" "${WORK}/exfil_cmd.py" > /dev/null 2>&1 || true
else
    fail "no C compiler available to build nginx service wrapper"
fi
capture_delta "nginx->shell + etc/shadow + loopback TCP"; ATK3="${ATK_DELTA}"

echo "[B5] Blind OOD attack 4/5: python ctypes ptrace TRACEME/ATTACH"
cat > "${WORK}/attack_ptrace.py" <<'PYPTr'
import ctypes, os, signal, time

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
PTRACE_TRACEME = 0
PTRACE_ATTACH = 16
PTRACE_DETACH = 17

pid = os.fork()
if pid == 0:
    libc.ptrace(PTRACE_TRACEME, 0, None, None)
    os._exit(0)
for _ in range(50):
    wpid, _ = os.waitpid(pid, os.WNOHANG)
    if wpid:
        break
    time.sleep(0.02)
else:
    try:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass

pid2 = os.fork()
if pid2 == 0:
    time.sleep(0.25)
    os._exit(0)
time.sleep(0.05)
rc = libc.ptrace(PTRACE_ATTACH, pid2, None, None)
time.sleep(0.1)
if rc == 0:
    try:
        os.waitpid(pid2, os.WNOHANG)
    except OSError:
        pass
    libc.ptrace(PTRACE_DETACH, pid2, None, None)
    try:
        os.kill(pid2, signal.SIGCONT)
    except OSError:
        pass
try:
    os.waitpid(pid2, 0)
except OSError:
    pass
PYPTr
in_cg python3 "${WORK}/attack_ptrace.py" > /dev/null 2>&1 || true
capture_delta "ptrace attach"; ATK4="${ATK_DELTA}"

echo "[B6] Blind OOD attack 5/5: raw io_uring IORING_OP_OPENAT + IORING_OP_CONNECT submission"
ATK5=0
IOURING_SKIPPED=0
if [[ -n "${CC_BIN}" ]]; then
    cat > "${WORK}/probe_iouring.c" <<'CIOURING'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/etc/hostname";
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));

    int ring_fd = (int)syscall(__NR_io_uring_setup, 8, &p);
    if (ring_fd < 0) {
        if (errno == ENOSYS || errno == EPERM) {
            printf("IO_URING_UNSUPPORTED\n");
            return 77;
        }
        perror("io_uring_setup");
        return 1;
    }

    size_t sq_ring_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned int);
    size_t cq_ring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (cq_ring_sz > sq_ring_sz)
            sq_ring_sz = cq_ring_sz;
        cq_ring_sz = sq_ring_sz;
    }

    char *sq_ring = mmap(NULL, sq_ring_sz, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQ_RING);
    if (sq_ring == MAP_FAILED) {
        perror("mmap sq_ring");
        close(ring_fd);
        return 1;
    }

    char *cq_ring;
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        cq_ring = sq_ring;
    } else {
        cq_ring = mmap(NULL, cq_ring_sz, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_CQ_RING);
        if (cq_ring == MAP_FAILED) {
            perror("mmap cq_ring");
            munmap(sq_ring, sq_ring_sz);
            close(ring_fd);
            return 1;
        }
    }

    struct io_uring_sqe *sqes = mmap(NULL,
        p.sq_entries * sizeof(struct io_uring_sqe),
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
        ring_fd, IORING_OFF_SQES);
    if (sqes == MAP_FAILED) {
        perror("mmap sqes");
        if (cq_ring != sq_ring)
            munmap(cq_ring, cq_ring_sz);
        munmap(sq_ring, sq_ring_sz);
        close(ring_fd);
        return 1;
    }

    unsigned int *sq_tail = (unsigned int *)(sq_ring + p.sq_off.tail);
    unsigned int *sq_mask = (unsigned int *)(sq_ring + p.sq_off.ring_mask);
    unsigned int *sq_array = (unsigned int *)(sq_ring + p.sq_off.array);
    unsigned int *cq_head = (unsigned int *)(cq_ring + p.cq_off.head);
    unsigned int *cq_tail = (unsigned int *)(cq_ring + p.cq_off.tail);
    unsigned int *cq_mask = (unsigned int *)(cq_ring + p.cq_off.ring_mask);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq_ring + p.cq_off.cqes);

    int submitted = 0;
    int rc = 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(9);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    for (int i = 0; i < 8; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            perror("socket");
            rc = 1;
            break;
        }

        unsigned int tail = *sq_tail;
        unsigned int idx1 = tail & *sq_mask;
        unsigned int idx2 = (tail + 1) & *sq_mask;

        memset(&sqes[idx1], 0, sizeof(sqes[idx1]));
        sqes[idx1].opcode = IORING_OP_OPENAT;
        sqes[idx1].fd = AT_FDCWD;
        sqes[idx1].addr = (uint64_t)(uintptr_t)path;
        sqes[idx1].open_flags = O_RDONLY;
        sqes[idx1].user_data = 0x100u + (unsigned int)i;
        sq_array[idx1] = idx1;

        memset(&sqes[idx2], 0, sizeof(sqes[idx2]));
        sqes[idx2].opcode = IORING_OP_CONNECT;
        sqes[idx2].fd = s;
        sqes[idx2].off = sizeof(sa);
        sqes[idx2].addr = (uint64_t)(uintptr_t)&sa;
        sqes[idx2].user_data = 0x200u + (unsigned int)i;
        sq_array[idx2] = idx2;

        *sq_tail = tail + 2;

        int ret = (int)syscall(__NR_io_uring_enter, ring_fd, 2, 2,
                               IORING_ENTER_GETEVENTS, NULL, 0);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            perror("io_uring_enter");
            rc = 1;
            close(s);
            break;
        }
        submitted += ret;

        unsigned int head = *cq_head;
        int reaped = 0;
        while (head != *cq_tail && reaped < 2) {
            struct io_uring_cqe *cqe = &cqes[head & *cq_mask];
            unsigned int tag = (unsigned int)(cqe->user_data >> 8);
            int res = cqe->res;
            if (tag == 1 && res >= 0) {
                close(res);
            } else if (res < 0 && res != -ECONNREFUSED && res != -EINPROGRESS) {
                /* openat/connect errors are non-fatal for probe liveness */
            }
            head++;
            reaped++;
        }
        *cq_head = head;
        close(s);
    }

    printf("IO_URING_SUBMITTED %d\n", submitted);
    munmap(sqes, p.sq_entries * sizeof(struct io_uring_sqe));
    if (cq_ring != sq_ring)
        munmap(cq_ring, cq_ring_sz);
    munmap(sq_ring, sq_ring_sz);
    close(ring_fd);
    return rc;
}
CIOURING
    if "${CC_BIN}" -O2 -Wall -o "${WORK}/probe_iouring" "${WORK}/probe_iouring.c"; then
        set +e
        in_cg "${WORK}/probe_iouring" "${WORK}/etc/shadow" \
            > "${WORK}/iouring.out" 2>&1
        IOU_RC=$?
        set -e
        if [[ "${IOU_RC}" -eq 77 ]]; then
            IOURING_SKIPPED=1
            echo "  io_uring probe: skipped (ENOSYS/EPERM)"
        elif [[ "${IOU_RC}" -ne 0 ]]; then
            fail "io_uring probe: failed (rc=${IOU_RC}): $(cat "${WORK}/iouring.out")"
        else
            IOU_SUB="$(awk '/IO_URING_SUBMITTED/ {print $2}' "${WORK}/iouring.out")"
            echo "  io_uring probe: ${IOU_SUB} SQEs submitted (OPENAT ${WORK}/etc/shadow + CONNECT 127.0.0.1:9)"
            if [[ -z "${IOU_SUB}" || "${IOU_SUB}" -le 0 ]]; then
                fail "io_uring probe: succeeded but submitted no SQEs (rc=0, output=$(cat "${WORK}/iouring.out"))"
            fi
        fi
    else
        fail "io_uring probe: failed to compile"
    fi
else
    fail "io_uring probe: no C compiler available"
fi
capture_delta "io_uring async openat+connect"; ATK5="${ATK_DELTA}"

echo "[B7] Sleeping 2s for alert-sink flush..."
sleep 2
curl -sf --max-time 10 "http://127.0.0.1:${METRICS_PORT2}/metrics" > "${WORK}/metrics2.txt" || \
    fail "failed to query attack metrics endpoint"
SINK_DELIVERED="$(metric_val "${WORK}/metrics2.txt" syn4ps3_sys_sink_delivered_total)"

echo "[B8] Stopping attack sys-serve cleanly..."
stop_serve "${SERVE_PID}"
SERVE_PID=""

ATK_TOTAL="$(count_alert_lines "${WORK}/attack_events.ndjson" "${CG_ID}")"
SINK_RECEIVED="$(count_ecs_lines "${WORK}/sink_received.ndjson")"
SINK_TS_STATS="$(python3 - "${WORK}/sink_received.ndjson" <<'PY'
import json, sys
bad = 0
ecs = 0
ok = 0
try:
    fh = open(sys.argv[1], errors="replace")
except OSError:
    print("0 0 0")
    sys.exit(0)
with fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if "ecs.version" in rec and "event" in rec:
            ecs += 1
            ts = rec.get("@timestamp") or ""
            if not isinstance(ts, str) or not ts or ts.startswith("1970-"):
                bad += 1
            else:
                ok += 1
print(f"{bad} {ecs} {ok}")
PY
)"
read -r SINK_TS_BAD SINK_TS_ECS SINK_TS_OK <<< "${SINK_TS_STATS}"

BENIGN_FP_RATE="$(awk -v a="${BENIGN_ALERTS}" -v e="${BENIGN_EVALS}" 'BEGIN {
    if (e <= 0) { printf "100.00" } else { printf "%.2f", (a * 100.0) / e }
}')"

echo
echo "==================== BLIND EVALUATION SUMMARY ===================="
printf '%-48s %s\n' "Blind benign evaluations:" "${BENIGN_EVALS}"
printf '%-48s %s\n' "Blind benign alerts:" "${BENIGN_ALERTS}"
printf '%-48s %s%%\n' "Blind benign FP rate:" "${BENIGN_FP_RATE}"
printf '%-48s %s\n' "Autopilot promotions:" "${PROMOTIONS}"
printf '%-48s %s\n' "Blind OOD attack 1 (memfd fileless exec):" "${ATK1}"
printf '%-48s %s\n' "Blind OOD attack 2 (unshare ns escape):" "${ATK2}"
printf '%-48s %s\n' "Blind OOD attack 3 (nginx->shell cred-exfil):" "${ATK3}"
printf '%-48s %s\n' "Blind OOD attack 4 (ptrace):" "${ATK4}"
printf '%-48s %s\n' "Blind OOD attack 5 (io_uring openat+connect):" "${ATK5}"
printf '%-48s %s\n' "Blind OOD total attack alerts:" "${ATK_TOTAL}"
printf '%-48s %s\n' "Durable HTTP sink alerts delivered:" "${SINK_DELIVERED}"
printf '%-48s %s\n' "Durable HTTP sink ECS lines received:" "${SINK_RECEIVED}"
printf '%-48s %s\n' "Durable HTTP sink wall-clock @timestamps:" "${SINK_TS_OK}/${SINK_TS_ECS} (bad=${SINK_TS_BAD})"
echo "================================================================="

[[ "${BENIGN_EVALS}" -gt 0 ]] || fail "no sys events observed for blind benign workloads in cgroup ${CG} (id=${CG_ID})"
if awk -v r="${BENIGN_FP_RATE}" 'BEGIN { exit !(r + 0 > 0.5) }'; then
    fail "blind benign FP rate ${BENIGN_FP_RATE}% exceeds 0.5%"
fi
[[ "${AUTOPILOT_OK}" -eq 1 ]] || fail "autopilot did not promote the clean blind cgroup to lsm"
[[ "${ATK1}" -ge 1 ]] || fail "blind OOD attack 1 (memfd fileless exec) fired zero cgroup-scoped alerts"
[[ "${ATK2}" -ge 1 ]] || fail "blind OOD attack 2 (unshare ns escape) fired zero cgroup-scoped alerts"
[[ "${ATK3}" -ge 1 ]] || fail "blind OOD attack 3 (nginx->shell cred-exfil) fired zero cgroup-scoped alerts"
[[ "${ATK4}" -ge 1 ]] || fail "blind OOD attack 4 (ptrace) fired zero cgroup-scoped alerts"
if [[ "${IOURING_SKIPPED}" -eq 0 ]]; then
    [[ "${ATK5}" -ge 1 ]] || fail "blind OOD attack 5 (io_uring openat+connect) fired zero cgroup-scoped alerts"
fi
[[ "${ATK_TOTAL}" -gt 0 ]] || fail "blind OOD attacks produced zero alerts"
[[ "${SINK_DELIVERED}" -gt 0 ]] || fail "durable HTTP alert sink delivered zero alerts (metric=0)"
[[ "${SINK_RECEIVED}" -gt 0 ]] || fail "durable HTTP alert sink received zero ECS alerts"
[[ "${SINK_TS_BAD}" -eq 0 ]] || fail "durable HTTP sink ECS alerts carry epoch/1970-01-01 @timestamp (bad=${SINK_TS_BAD})"
[[ "${SINK_TS_OK}" -gt 0 ]] || fail "durable HTTP sink ECS alerts lacked real wall-clock @timestamp"

echo "BLIND_EVAL_OK"
