# syn4ps3

CPU-only Linux eBPF CO-RE XDP + host/kernel-event + Go neural inference engine, hot-pluggable kernel module fabric, and machine-speed binary swarm actuator. Executes quantized fixed-point MLPs directly inside XDP hooks over IPv4/IPv6 UDP and inside system-wide tracepoint/fentry/BPF LSM hooks (`float_ops=0`), bridges LLMs to edge nodes via 20 MCP JSON-RPC 2.0 tools over 64-byte `int8` latent vectors, routes individual cgroups/pods to distinct host-event model slots and enforcement policies, forwards quantized tensors node-to-node inside XDP across L2 and strict `rp_filter=1` routed L3 networks (`bpf_fib_lookup` + zero-drop cold-ARP fallback), and synchronizes distributed KV state, quorum lease locks, and multi-KB binary blobs/models across a self-healing binary peer mesh (`"SYNK"`).

## Install

### Release binaries (verified with `SHA256SUMS`)

Download the binary for your OS/architecture plus `SHA256SUMS` from the [GitHub Releases](https://github.com/fr0g-66723067-io/syn4ps3/releases) page:

```bash
VERSION=v0.3.0
OS=linux   # linux | darwin | windows
ARCH=amd64 # amd64 | arm64 (windows: amd64)
BASE="https://github.com/fr0g-66723067-io/syn4ps3/releases/download/${VERSION}"

curl -fsSLO "${BASE}/syn4ps3_${VERSION}_${OS}_${ARCH}"
curl -fsSLO "${BASE}/SHA256SUMS"
grep "syn4ps3_${VERSION}_${OS}_${ARCH}" SHA256SUMS | sha256sum -c -
chmod +x "syn4ps3_${VERSION}_${OS}_${ARCH}"
"./syn4ps3_${VERSION}_${OS}_${ARCH}" version
```

### Build from source (pure Go, no Clang required)

Precompiled CO-RE eBPF objects (`internal/bpf/{xdpnn,xdpv2,xdpplug,sysv2}_bpfel.o`) are committed in the tree, so building the CLI requires only **Go `1.27.3+`** (`CGO_ENABLED=0`):

```bash
go build -o bin/syn4ps3 ./cmd/syn4ps3
./bin/syn4ps3 version
./bin/syn4ps3 verify
```

To regenerate eBPF bytecode from `bpf/*.c` on Linux, install `clang` (with BPF target) and `bpftool` and run `make generate`.

### Optional Python export environment (`torch` + `numpy`)

`tools/export_weights.py` uses only the Python 3 standard library for `--demo` and JSON exports. To export PyTorch (`.pt`/`.pth`) or NumPy (`.npz`) checkpoints, create an isolated CPU-only `.venv` with `uv` (recommended) or standard `venv` + `pip` using [tools/requirements-export.txt](tools/requirements-export.txt):

```bash
# Quick setup (uses uv if installed, otherwise python3 -m venv + pip)
make python-env

# Or manually with uv (CPU-only PyTorch wheels, ~200 MiB):
uv venv .venv
uv pip install --python .venv/bin/python --index-strategy unsafe-best-match -r tools/requirements-export.txt

# Or manually with standard Python venv + pip:
python3 -m venv .venv
.venv/bin/pip install -r tools/requirements-export.txt
```

## Platform & Kernel Matrix

| Target | Build & CLI Clients / `serve-udp` / `mcp-serve` / Static `verify` | Linux XDP / eBPF Runtime | Status |
| --- | --- | --- | --- |
| `linux/amd64` | Full | Full (v1: Linux `5.8+`; v2 & plugins: Linux `5.17+` with `CONFIG_DEBUG_INFO_BTF=y`) | Tested & benchmarked on Linux `7.0` |
| `linux/arm64` | Full | CO-RE little-endian (`bpfel`) compatible | Verified on Linux `6.8.0-147-generic` (`aarch64` QEMU: all 38 CO-RE programs + `BPF_PROG_TEST_RUN` suites) |
| `darwin/amd64` | Full | Returns `ErrLinuxOnly` | Cross-compiled in CI |
| `darwin/arm64` | Full | Returns `ErrLinuxOnly` | Cross-compiled in CI |
| `windows/amd64` | Full | Returns `ErrLinuxOnly` | Cross-compiled in CI |

Privileged Linux XDP/netns integration suites additionally require `CAP_BPF` + `CAP_NET_ADMIN` (or `root`), `iproute2` (`ip`, `tc`), `python3`, `util-linux` (`mountpoint`), and `kmod` (`modprobe netdevsim` for `test-offload`).

## Quick Start

### Unprivileged (any OS: Linux, macOS, Windows)

```bash
# Audit all 38 embedded CO-RE eBPF programs (.BTF, .BTF.ext, float_ops=0)
./bin/syn4ps3 verify

# Run userspace v1 UDP inference baseline and verify bit-exact parity
./bin/syn4ps3 serve-udp --listen 127.0.0.1:19999 --weights testdata/weights_trained.json &
SRV_PID=$!
./bin/syn4ps3 send --addr 127.0.0.1:19999 --samples testdata/samples_trained.json --weights testdata/weights_trained.json
kill "${SRV_PID}"
```

### Bring Your Own Dataset & External Quantization

Train v1 (`16 -> 8 -> 4`) or v2 (`64 -> 32 -> 16 -> 8`) XDP models on your own labeled CSV, JSON, or JSONL/NDJSON datasets with automatic feature normalization (`auto|none|maxabs|minmax|zscore`), string label mapping, and stratified splits—or quantize externally trained PyTorch/NumPy float64 weights directly into bit-exact XDP `int8`/`int32` models:

```bash
# Extract 64-D v2 flow features from a classic .pcap capture (matching bpf/xdp_v2.c) and train directly
./bin/syn4ps3 v2-extract-pcap \
  --in ./capture.pcap --out ./pcap_flows.csv \
  --ip-labels 10.0.0.5=benign_web,10.0.0.9=port_scan --stride 4 --min-packets 4
./bin/syn4ps3 v2-train --dataset ./pcap_flows.csv --out-weights ./pcap_xdp.json --out-samples ""

# Train a v2 8-class XDP model on a custom CSV dataset and persist the feature Scaler
./bin/syn4ps3 v2-train \
  --dataset ./my_flows.csv --scale zscore --split 0.8 \
  --out-weights ./my_v2_xdp.json --out-scaler ./my_scaler.json

# Or run Quantization-Aware Training (QAT) in PyTorch (.venv) for noisy real-world datasets
.venv/bin/python tools/qat_v2.py --dataset ./my_flows.csv --out /tmp/qat_v2.pt --out-scaler /tmp/qat_scaler.json
.venv/bin/python tools/export_weights.py --arch v2 --in /tmp/qat_v2.pt --out /tmp/qat_float.json
./bin/syn4ps3 v2-quantize --in /tmp/qat_float.json --calib ./my_flows.csv --scaler /tmp/qat_scaler.json --out-weights /tmp/qat_xdp.json

# Export float64 weights via the built-in --demo (stdlib only) and quantize for XDP
python3 tools/export_weights.py --demo --arch v2 --out /tmp/v2_float.json --demo-calib /tmp/v2_calib.csv
./bin/syn4ps3 v2-quantize --in /tmp/v2_float.json --calib /tmp/v2_calib.csv --out-weights /tmp/v2_xdp.json

# Export a PyTorch state_dict (.pt/.pth) or NumPy archive (.npz) using .venv
.venv/bin/python tools/export_weights.py --arch v2 --in ./model.pt --out /tmp/torch_v2_float.json
./bin/syn4ps3 v2-quantize --in /tmp/torch_v2_float.json --calib ./my_calib.csv --out-weights ./torch_v2_xdp.json

.venv/bin/python tools/export_weights.py --arch v2 --in ./model.npz --out /tmp/npz_v2_float.json \
  --keys w1=L1_W,b1=L1_b,w2=L2_W,b2=L2_b,w3=L3_W,b3=L3_b --transpose --no-gelu --no-residual
./bin/syn4ps3 v2-quantize --in /tmp/npz_v2_float.json --calib ./my_calib.csv --out-weights ./npz_v2_xdp.json
```

### Go SDK (`pkg/syn4ps3`)

Embed `syn4ps3` wire framing, SipHash-2-4 authentication, v1/v2 UDP clients, swarm coordinator, BYO dataset/scaler helpers, and float-to-XDP quantizers directly in any Go module (**100% Go stdlib, zero third-party dependencies**, `CGO_ENABLED=0` across Linux, macOS, and Windows):

```go
package main

import (
	"context"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

func main() {
	cl, err := syn4ps3.DialV2("10.99.7.2:9998", 250*time.Millisecond, 2, 1)
	if err != nil {
		panic(err)
	}
	defer cl.Close()

	var x [syn4ps3.V2InDim]int8
	item, rtt, err := syn4ps3.InferV2(context.Background(), cl, 0, x)
	_, _, _ = item, rtt, err
}
```

### Runnable Examples (`examples/`)

Five end-to-end applications built on `pkg/syn4ps3` run unprivileged on Linux, macOS, and Windows (via `ListenV2UDP` / `v2-serve-udp`) and switch to live Linux kernel XDP (`v2-serve` / `swarm-node`) with `--addr` or `--nodes`:

| Example | What it demonstrates | Quick Run |
| --- | --- | --- |
| [examples/01-pytorch-xdp-classifier](examples/01-pytorch-xdp-classifier/README.md) | Train a real PyTorch `64->32->16->8` residual GELU flow classifier in `.venv` -> `export_weights.py` -> `v2-quantize` -> 4x batched Go SDK scoring (`BatchInferV2`) + `PolicyEnforceV2` drop proof | `./examples/01-pytorch-xdp-classifier/run.sh` |
| [examples/02-adaptive-controller](examples/02-adaptive-controller/README.md) | Closed-loop SipHash-2-4 authenticated Observe -> Decide -> Act controller (`PolicySetV2`, atomic slot-flip `WeightDeltaV2`, replay rejection proof, `FlowResetV2`) | `go run ./examples/02-adaptive-controller` |
| [examples/03-mcp-edge-swarm](examples/03-mcp-edge-swarm/README.md) | Zero-dependency Go MCP JSON-RPC 2.0 stdio client driving `syn4ps3 mcp-serve` (protocol negotiation, read-only policy denial + audit log, live `swarm_ping`, and `--live-swarm` 2-node XDP orchestration via `run_live_xdp.sh`) | `go run ./examples/03-mcp-edge-swarm` |
| [examples/04-pcap-to-xdp-defense](examples/04-pcap-to-xdp-defense/README.md) | End-to-end PCAPNG capture -> `v2-extract-pcap` -> PyTorch QAT (`tools/qat_v2.py`) -> `v2-quantize` -> `v2-serve-udp --metrics-listen` -> Go SDK scoring + Prometheus `/metrics` scrape | `./examples/04-pcap-to-xdp-defense/run.sh` |
| [examples/05-kernel-event-guard](examples/05-kernel-event-guard/README.md) | Host/kernel-event behavioral guard: `sys-train` -> `sys-serve` (audit-first, `--scope-cgroup`) -> `sys-record` -> retrain -> live `sys-policy` / `sys-allowlist` exercise with PID 1/kthread/self hard-exemptions | `./examples/05-kernel-event-guard/run.sh` |

### Privileged Linux XDP & Swarm Verification

```bash
make build          # build bin/syn4ps3 (uses committed CO-RE .o; run 'make generate' to recompile C)
make verify         # Clang Static Analyzer + UBSan/ASan + Linux kernel verifier audit (38 progs)
make verify-arm64   # Boot Linux aarch64 kernel in QEMU and run 38 verifier proofs + BPF_PROG_TEST_RUN
make test-sys       # privileged sys tracepoint/fentry/LSM behavioral tracer E2E suite
make test-sys-redteam # live red-team bypass suite (LRU churn, slow-drip OCSF, SYNS v2 epoch, cg-policy, quarantine)
make test-sys-swarm # live two-node swarm-node SYNK signed sys_model v2 hot-swap + epoch rollback rejection
make bench-sys      # measured sync/eBPF syscall overlay overhead + fast-filter A/B on the live host kernel (Linux 7.0)
make eval-sys-corpus # real kernel corpus (1,193 vectors, all 8/8 classes) + QAT confusion-matrix gate
make eval-sys-blind  # independent blind benchmark (benign soak + autopilot + unseen OOD attacks + durable sink)
make test           # unprivileged Go -race unit suite
make test-bpf       # privileged kernel BPF_PROG_TEST_RUN suite (v1 + v2 + all 4 plugins)
make test-v2        # 2-netns native XDPDriverMode v2 inline-defense + throughput suite
make test-swarm     # 3-netns native XDPDriverMode 14-tool MCP + cold-ARP + 30% loss chaos + blob sync
make test-swarm-l3  # 4-netns 3-subnet strict rp_filter=1 L3 routed bpf_fib_lookup + SYNK suite
make bench-v2       # 2-netns v2 XDPDriverMode vs userspace UDP benchmark (IPv4 & IPv6, batch 1 & 4)
make test-all       # full verification, unit, BPF, E2E, and benchmark pipeline
```

## Key Capabilities

- **v1 Compact XDP Engine ([bpf/xdp_nn.c](bpf/xdp_nn.c), UDP `:9999`, `"SYN4"` 29B)**: 2-layer fixed-point ReLU MLP (`16 -> 8 -> 4`, 160 MACs), atomic double-buffered hot-swap, composite `(src_ip, src_port)` LRU hybrid dedup/replay, 2-node chained `bpf_redirect` inference, 256 KiB `events_rb` telemetry, and SmartNIC `xdp_nn_offload_prog` (`netdevsim` verified).
- **v2 Scalable 4-Stage Tail-Call ML Engine ([bpf/xdp_v2.c](bpf/xdp_v2.c), UDP `:9998`, `"SYN5"` 272B, IPv4 & IPv6)**: 3-layer residual quantized-GELU MLP (`64 -> 32 -> 16 -> 8`, 2,688 MACs; up to 4x batched = 10,752 MACs/pkt at `74k-190k infer/s`, `p50=20-47 us`), 8 concurrent double-buffered models, pure-integer Softmax confidence LUT, IPv4 & IPv6 (`ETH_P_IPV6`, RFC 8200 UDP checksums) inference, collision-free 128-bit IPv6/IPv4 per-flow LRU autonomous inline `XDP_DROP` defense with live `BPF_MAP_TYPE_LPM_TRIE` CIDR allowlist bypass (`v2-allowlist`, `--allowlist-cidrs`), and closed-loop `v2-adapt`.
- **Dynamic Hot-Pluggable eBPF Kernel Modules ([bpf/xdp_plugins.c](bpf/xdp_plugins.c))**: 8 runtime slots (`v2_plugins[0..7]`) loading 4 independently verified CO-RE modules (`mod_entropy_probe`, `mod_xor_cipher`, dual-signature `mod_pattern_guard`, `mod_latency_beacon`) via `MapReplacements` with zero XDP detach, live Q8 EWMA telemetry, and autonomous in-kernel `conf_threshold` tightening.
- **Zero-Copy XDP-to-XDP Forwarding & Cold-ARP/NDP Fallback (`OP_SWARM_FORWARD = 0x0C`)**: Source-IP-honest 2-node triangular forwarding over IPv4 (`AF_INET`) and IPv6 (`AF_INET6`) across L2 bridges (`69-87 us` median, 8-13x faster than userspace relay) and strict `rp_filter=1` routed L3 networks (`93 us` median) via `bpf_fib_lookup()`, authenticated at both Hop 1 and Hop 2, and backed by `v2_fwd_rb` zero-drop cold-neighbor fallback (`retries=0`).
- **Zero-Downtime Key Rotation, Live Reload & Pure-Python Client**: Dual-key grace slot (`prev_auth_k0/k1`) in `v2_ctrl_map`, `v2-serve-udp`, and `"SYNK"` mesh enables rolling 128-bit key rotation via `SIGHUP` (`systemctl reload`) or `syn4ps3 v2-rotate-key` without detaching XDP or dropping packets. Pair with the zero-dependency pure-Python `"SYN5"` client ([tools/syn4ps3_client.py](tools/syn4ps3_client.py)) for direct ML-to-XDP scoring and policy control over IPv4/IPv6.
- **Self-Healing Binary Peer Mesh & MCP Bridge (`"SYNK"` UDP `:9997`, `mcp-serve`)**: End-to-end domain-separated SipHash-2-4 authenticated control/return/peer frames, kernel-enforced `os.Root` filesystem sandboxing, 16-bucket hierarchical anti-entropy (verified under 30% `tc netem` loss), replicated Lamport GC watermarks + snapshot replacement, quorum lease locks with monotonic fencing tokens, multi-KB chunked file & live 2,928-byte model hot-swap sync, and 20 MCP tools over stdio (read-only by default).
- **Unified Host/Kernel-Event Neural Engine (`bpf/sys_v2.c`, `bpf/sys_core.h`, `sys-*`)**: **24 CO-RE programs** (15 Tier-1 = 14 tracepoints + `fentry/commit_creds`, with `sys_tp_io_uring_submit` on `tracepoint/io_uring/io_uring_submit_req` best-effort optional when `CONFIG_IO_URING` is absent — adding `sched_process_fork` lineage, `sys_enter_setns`, `sys_enter_io_uring_setup`, `io_uring_submit_req`, and `sys_enter_process_vm_writev` — plus 9 optional synchronous BPF LSM hooks = 24 total) score per-process behavior over 64-D monotonic-counter features into 8 behavioral classes (`benign_sys`, `priv_escalation`, `mem_corruption`, `code_injection`, `fileless_exec`, `container_escape`, `kernel_tamper`, `cred_exfil_shell`). Hardened with a `(dev, ino)` executable identity allowlist (`sys_allow_inode_map`) so `prctl(PR_SET_NAME)` comm spoofing cannot bypass LSM enforcement, cross-process parent→child taint inheritance with a per-cgroup shared taint map (`sys_cgroup_map`), IPv6 `socket_connect` peer tracking, and `--eval-stride` gating for bursty syscalls. Defaults to `audit` mode, hard-exempts PID 1, kernel threads, and the tracer itself, supports `--scope-cgroup`, exposes a live `sys-policy` failsafe plus PID/cgroup/comm/inode allowlists (`sys-allowlist`), auto-quarantines high-confidence peers in a pinned XDP `v2_flow_map` via `--xdp-pin-dir`, and distributes 2,928-byte sys models across the `SYNK` swarm mesh (`kind="sys_model"`).
- **Phase 3 sys Hardening, Fast Filter, Quarantine & Signed Models**:
  - **Two-stage fast pre-filter** (`--fast-filter=true` default on `sys-serve`, `SYS_FLAG_FAST_FILTER`, `SYS_STAT_FAST_FILTER_SKIP=20`, `syn4ps3_sys_fast_filter_skip_total`): live Linux 7.0 `make bench-sys` (`eval_stride=1`) cuts `socket_connect_lo` from `13,247 ns/op` to `2,142 ns/op` (**6.18x**) and `mprotect_rw_rx` from `54,716 ns/op` to `8,494 ns/op` (**6.44x**), reducing `eval_count` from `8,971` to `1,140` (`fast_filter_skip=7,866`, `ring_drop=0`, `reentrant_skip=0`).
  - **Bidirectional XDP ↔ Host correlation & timed quarantine**: XDP-dropped peers sync into `sys_suspect_peer_map` (`LRU_HASH`, 4096 entries, unified 16-byte IPv6/IPv4-mapped key, TTL via `CLOCK_BOOTTIME`) every 1s when `--xdp-pin-dir` is set; `SYS_STAT_XDP_PEER_TAINT=21` (`syn4ps3_sys_xdp_peer_taint_total`) taints local processes connecting to flagged peers, while host→XDP quarantines expire via `--quarantine-ttl` (default `5m`). Managed by CLI `syn4ps3 sys-quarantine` (`--list`, `--add`, `--remove`, `--ttl`, `--score`, `--target sys|xdp|both`) and MCP `sys_quarantine`.
  - **Ed25519 signed `"SYNS"` sys models & canary auto-rollback**: 80-byte `"SYNS"` v2 binary header (`magic + version=2 + reserved + uint64 LE epoch + 64-byte Ed25519 sig` over `header[0:16] || rawModel`) wraps the 2,928-byte model. CLI `sys-keygen`, `sys-sign` (`--epoch`), `sys-verify-sig` (`--min-epoch`); `--sys-model-pubkey` (fail-closed) and `--min-epoch` on `sys-serve` and `sys-swap`; `--sys-model-privkey`, `--sys-min-epoch`, `--sys-sign-epoch`, `--canary-window`, `--canary-max-deny-spike` on `swarm-node` auto-roll back the previous model slot if `syn4ps3_sys_lsm_deny_total` spikes above threshold, while workers enforce monotonic epoch floors and reject older validly-signed replays (`SysReplayRejects()`).
  - **Kubernetes/container cgroup workload enrichment**: `internal/sysmeta` resolves `cgroup_id` to `{runtime, namespace, pod_name, pod_uid, container_id, unit}` (systemd & cgroupfs kubepods, Docker, Podman, systemd units); `--cgroup-root` and `--k8s-pod-meta` enrich JSONL alerts with `"workload"` metadata.
- **Phase 4 sys Multi-Model Routing, Lineage Alerts, Anti-Rollback & Real 8/8-Class Corpus**:
  - **Per-cgroup multi-model & policy routing (`sys_cg_policy_map`, 15 sys BPF maps, `SYS_MAX_MODELS=4`)**: 8-byte `struct sys_cgroup_policy` (`policy_mask`, `enforce_mode`, `model_id`, `conf_threshold`, `flags`) in `BPF_MAP_TYPE_HASH` `sys_cg_policy_map` (1024 entries) routes individual cgroups/pods to distinct model slots (`0..3`) with independent enforcement modes, masks, and confidence thresholds. Managed by CLI `syn4ps3 sys-cg-policy` (`--cgroup`, `--model-id`, `--enforce`, `--policy-mask`, `--conf-threshold`, `--load-model`, `--list`, `--remove`), repeatable `--model-slot <id>=<path>` on `sys-serve`, and MCP `sys_cg_policy` (`list` read-only; `set`/`remove` gated by `--allow-mutations`).
  - **Process-tree lineage & structured OCSF / Elastic ECS alerts**: `internal/sysmeta.ResolveProcessLineage` walks `/proc/<pid>/{stat,exe,cmdline}` up to 6 ancestors; `--alert-format json|ocsf|ecs` and `--lineage` on `sys-serve`/`sys-watch` emit OCSF v1.1.0 Detection Findings (`class_uid: 2004`) or Elastic ECS 8.11 alerts with full process ancestry and K8s pod/container metadata.
  - **Full 8/8-class real kernel corpus & QAT gate**: `make eval-sys-corpus` captures **1,193 real post-trigger Linux 7.0 kernel vectors across all 8/8 classes (`0..7`)**, including 251 real `priv_escalation` vectors, into `testdata/v2_sys_real_corpus.csv`. The recalibrated `testdata/v2_sys_model.json` passes `TestSysModelRealBenignFalsePositiveGate` (**0/600** workstation FP), `TestSysModelAnomalyRecallGate` (**640/640** synthetic 8-class), `TestSysModelRealCorpusConfusionMatrixGate` (**0/246** full & **0/72** 30%-split benign FP; all 7 real attack classes `1..7` **94.12%–100%** full / **96.67%–100%** 30% split), and `examples/05-kernel-event-guard` (**10/10 PASS**).
  - **Live red-team, multi-node swarm & GKE proof**: `make test-sys-redteam` exercises LRU fork/exit churn (300 rapid children), fast-filter slow-drip escalation + OCSF `class_uid:2004` verification, `"SYNS"` v2 anti-rollback (epoch 5 accepted vs epoch 3 rejected at `--min-epoch 5`), live `sys-cg-policy` slot 1, and live `sys-quarantine`; `make test-sys-swarm` proves two-node `swarm-node` `SYNK` signed v2 (`epoch=2`) hot-swap (`active_slot 0 -> 1`), `epoch=1` rollback rejection, and `/metrics` scrape. Live GCP GKE (`v1.36.6-gke.1146000`, `Ubuntu 24.04.5 LTS`, kernel `6.8.0-1066-gke`, `containerd://2.3.7`, `privileged: false`) returned `/healthz` `HTTP 200` and scraped `1,563` live cluster events, `917` MLP evals, `455` fast-filter skips, `0` ringbuf drops, and `0` errors (codified in `deploy/k8s/daemonset-sys.yaml`).

- **Phase 5 (`v0.8.0`) Kernel Fidelity, Autopilot, Durable Sink & Blind Benchmark**:
  - **Kernel signal fidelity closures**: `sys_lsm_file_open` matches sensitive paths parent-dir-aware (`etc/{shadow,gshadow,sudoers}`, `proc/kallsyms`, `dev/kmem`, `<pid>|self/mem`); `sys_tp_exec` / `sys_lsm_bprm` flag parent-to-child service→shell role mismatch (`SYS_PFLAG_SHELL_FROM_SVC`, `f29=120`) when long-running services (`nginx`/`postgres`/`redis-server`/`java`/`node`/etc.) spawn shells or network tools (`sh`/`bash`/`python3`/`nc`/`socat`/`curl`/`wget`); post-setup `io_uring` submissions are captured by `sys_tp_io_uring_submit` on `tracepoint/io_uring/io_uring_submit_req` (`IORING_OP_CONNECT`, `OPENAT`, `OPENAT2`, `SOCKET`, `URING_CMD`; best-effort optional when `CONFIG_IO_URING` is absent).
  - **Live Kubernetes pod watcher & staged autopilot**: `--k8s-auto` runs a zero-dependency stdlib HTTPS/TLS pod informer (`internal/sysmeta/k8s_watcher.go`) that populates `WorkloadMeta.Image` plus pod metadata; `--autopilot` (`--autopilot-soak`, `--autopilot-max-deny`) soaks each cgroup in audit, auto-allowlists observed benign `(dev, ino)` binaries, promotes to `SysEnforceLSM`, and reverts to audit on an `lsm_deny` spike without flapping (`internal/sysmeta/autopilot.go`).
  - **Durable non-blocking alert sink**: `--alert-sink-url`, `--alert-sink-format` (`webhook` | `elastic-bulk` | `otlp`), `--alert-sink-index`, `--alert-sink-auth-env`, `--alert-spool-dir`, and `--alert-spool-max-bytes` (`internal/sysmeta/sink.go`) deliver alerts asynchronously with a bounded disk spool; new Prometheus metrics `syn4ps3_sys_sink_{delivered,spooled,errors}_total` and `syn4ps3_sys_autopilot_{promotions,reversions}_total`.
  - **Calibrated quantized confidence & specialized 4-slot workload models**: `testdata/v2_sys_model.json` (slot 0 balanced default, `shift3=6`, `0/600` benign baseline FP, `95.3%–100.0%` example-05 attack confidence, `98.8%–100%` real corpus recall); `testdata/v2_sys_model_jit.json` (slot 1 JIT/compiler-tolerant, `shift3=7`, `0/600` high-conf benign FP, `100%` real corpus attack recall); `testdata/v2_sys_model_strict.json` (slot 2 strict ingress/DB, `shift3=7`, `0/600` high-conf benign FP, `>=99.58%` real corpus attack recall, `SYS_PFLAG_SHELL_FROM_SVC` conf `>= 231`).
  - **Independent blind benchmark (`make eval-sys-blind` / `scripts/eval_sys_blind.sh`)**: measured Linux 7.0 results — `15,338` blind benign evaluations (`go test`, `python3 sqlite3+mp`, `openssl speed`, `git`, `http.server`) yielding `0.54%` blind FP rate (`83/15,338`), `14` autopilot cgroup promotions, `4/4` unseen OOD attacks caught (`94` alerts: memfd `44`, CLI unshare `40`, `nginx->python3` cred-exfil `2`, ctypes ptrace `6`), and `94/94` alerts delivered to the durable HTTP ECS sink (`BLIND_EVAL_OK`).
  - **Production Helm chart & integration packs**: `deploy/helm/syn4ps3/` (Helm v3 chart with RBAC, GKE-proven AppArmor/seccomp/caps DaemonSet, `ServiceMonitor`, `PrometheusRule`); `deploy/integrations/elastic/` (Elastic 9.x ECS template + 3 Elastic Security detection rules NDJSON); `deploy/integrations/mcp/` (20-tool MCP stdio config + defensive containment runbook).
- **Phase 6 (`v0.9.0`) Runtime Accuracy, GitOps Annotations, mTLS Sink, Zero-Touch Helm & IAT-Invariant Slot 0 Model**:
  - **Runtime accuracy & container fixes**: boot-anchored UTC wall-clock timestamps (`sysmeta.KtimeToWallTime`) populate ECS `@timestamp` and OCSF `time` (eliminating `1970-01-01` monotonic uptime timestamps); `container.image.name` is emitted in both ECS 8.11 and OCSF v1.1 alerts from `WorkloadMeta.Image`; container-mount-namespace-safe `(dev, ino)` resolution (`ResolvePIDExeInode`, direct `os.Stat("/proc/<pid>/exe")` without host symlink resolution) is wired into `Autopilot.ObserveWithInode` / `OnPromoteInodes`, with centralized `SysCGPolicyFlagActive` enforcement in `SetCgroupPolicyPinned`; fast pre-filter hardening adds `sys_u32_bucket(ps->sock_connect_count)` to `sys_risk_sig_part3` so outbound exfiltration bursts after sensitive file reads cannot bypass `sys_fast_filter_skip`.
  - **GitOps Kubernetes pod-annotation → `sys_cg_policy_map` routing**: `--k8s-auto` parses `syn4ps3.66723067.io/model-slot` (`0..3`), `syn4ps3.66723067.io/enforce` (`audit|lsm|signal-stop|signal-kill`), `syn4ps3.66723067.io/conf-threshold` (`0..255`), and `syn4ps3.66723067.io/policy-mask`, automatically reconciling pinned `sys_cg_policy_map` entries as pods start, update, and terminate.
  - **mTLS / custom CA durable alert sink**: `--alert-sink-ca`, `--alert-sink-cert`, `--alert-sink-key`, and `--alert-sink-insecure-skip-verify` on `sys-serve`, plus `sys.alertSink.tlsSecretName` in the Helm chart.
  - **Zero-touch Helm v3 chart, `helm test`, CI parity gate & OCI publishing**: `deploy/helm/syn4ps3/` (`v0.9.0`) ships a byte-synced default model ConfigMap (`sys.model.createConfigMap: true` / `files/v2_sys_model.json`, overridable via `sys.model.existingConfigMap`), a `helm test` hook Pod (`templates/tests/test-metrics.yaml`), CI lint/template/CLI-flag parity gating in `.github/workflows/ci.yml`, and automated OCI publishing (`oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3`) in `.github/workflows/container.yml`.
  - **IAT-invariant Slot 0 QAT calibration & live `io_uring` + 5/5 blind benchmark**: `testdata/v2_sys_model.json` zeroes the 17 IAT columns (`f10, f48..f63`, `shifts=8,6,6`), with `0/600` high-confidence benign baseline FP, `0/246` full / `0/72` 30%-held-out real benign FP, `99.58%–100%` real corpus recall, and `10/10` example-05 at `98.8%–99.6%` attack confidence. `make test-sys-redteam` adds Check 6 (live `io_uring` `IORING_OP_OPENAT` + `IORING_OP_CONNECT` raw-syscall probe with `16` SQEs), and cgroup-scoped `make eval-sys-blind` measured on Linux 7.0: **`0.00%` (`0/500`) blind benign FP**, **`11` live autopilot promotions**, **`5/5` unseen OOD attacks caught** (`memfd` `1`, CLI `unshare` `2`, 50ms slow-drip `nginx->python3` cred-exfil `14`, ctypes `ptrace` `5`, raw `io_uring` `1`), and **`667/667` (`bad=0`) wall-clock ECS `@timestamp` lines** delivered over HTTP (`BLIND_EVAL_OK`).

## Security & Threat Model

- **Secret management**: Authenticated commands (`v2-serve`, `v2-send` control ops, `v2-adapt`, `swarm-node`, `swarm-exec`, `mcp-serve`) require a non-zero 128-bit SipHash-2-4 key via `--auth-key-file <path>` (mode `0600`) or `SYN4PS3_AUTH_KEY`. Commands refuse to start with the development key unless `--insecure-dev-key` is passed explicitly.
- **MCP read-only default**: `syn4ps3 mcp-serve` blocks mutating operations (`swarm_fs_op write`, `swarm_kv put/del`, `swarm_lock acquire/release`, `swarm_plugin_load/unload`, `swarm_adapt`, `swarm_blob_sync`, `swarm_dispatch_latent`, `sys_policy_set`, `sys_allowlist add/del`, `sys_quarantine add/remove`, `sys_cg_policy set/remove`) unless `--allow-mutations` or an explicit `--tools` allowlist is configured, and writes structured JSON audit logs to `stderr`. `sys_stats`, `sys_procs`, `sys_allowlist list`, `sys_quarantine list`, and `sys_cg_policy list` remain read-only.
- **Host-event ML guardrails**: `sys-serve` starts in `audit` mode (enforcement is opt-in via `--enforce lsm|signal-stop|signal-kill`), hard-exempts PID 1, kthreads, and itself in kernel space, hard-enforces only within `--scope-cgroup`/allowlists when configured, and can be reverted live with `syn4ps3 sys-policy --enforce audit` or over MCP `sys_policy_set`. Binary allowlists key on `(dev, ino)` resolved from `mm->exe_file->f_inode` so `PR_SET_NAME` comm spoofing cannot bypass LSM rules; high-confidence `c2_exfil`/`memory_corrupt`/`kernel_tamper` alerts can automatically quarantine the peer in a pinned XDP v2 `v2_flow_map` (`--xdp-pin-dir`) with TTL expiry (`--quarantine-ttl`), and XDP-dropped peers sync back into `sys_suspect_peer_map` to taint local processes. Incoming 2,928-byte `sys_model` blobs can be verified fail-closed against an Ed25519 public key (`--sys-model-pubkey`, `"SYNS"` envelope) with automatic canary rollback on LSM deny spikes.
- **Network trust boundaries**: v1 `"SYN4"` (`:9999`) and v2 unauthenticated inference/telemetry opcodes (`OP_INFER`, `OP_BATCH_INFER`, `OP_POLICY_ENFORCE`, `OP_FLOW_INFER`, `OP_PING`, `OP_STATS`) are intended for trusted/segmented networks. All control, swarm actuation, Hop-1/Hop-2 forwarding, return-path (`"SWR1"`), and peer-sync (`"SYNK"`) frames require domain-separated SipHash-2-4 MACs and replay protection.
- **Sandboxing**: `swarm-node` confines all filesystem and blob operations inside `--root` using Go's kernel-enforced `os.Root` (`openat2`), rejecting symlinks escaping root, non-regular files, and writes exceeding the 64 MiB sandbox quota. Host metrics (`hostname`, PID, RSS) require opt-in via `--allow-host-metrics`.

## Documentation

| Guide | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System topology diagram, v1/v2/plugin internals, all 38 verified CO-RE eBPF programs (network + host-event), full BPF map inventory (15 sys maps incl. `sys_cg_policy_map`), per-cgroup multi-model routing, OCSF/ECS lineage alerts, `"SYNS"` v2 anti-rollback, cryptographic trust boundaries, bounded-memory GC, sys hardening and XDP/swarm closed loop |
| [docs/PROTOCOLS.md](docs/PROTOCOLS.md) | Byte-accurate wire layouts for `"SYN4"` (29B), `"SYN5"` (272B, 12 opcodes), `"SWR1"` (264B signed `SwarmResult`), `"SYNK"` (11 peer mesh opcodes), domain-separated SipHash-2-4 MACs, and all 4 kernel ring buffers |
| [docs/CLI_AND_MCP.md](docs/CLI_AND_MCP.md) | All 49 CLI subcommands & flags (`v2-extract-pcap`, `v2-rotate-key`, `v2-allowlist`, 14 `sys-*` host-event commands incl. `sys-cg-policy`, `keygen`, `--metrics-listen`), BYO-dataset/QAT/quantize workflows, all 20 MCP JSON-RPC 2.0 tools, 4 dynamic eBPF plugin parameter tables, `Makefile` test, `bench-v2`, `bench-sys`, `eval-sys-corpus`, `eval-sys-blind`, `test-sys-redteam`, and `test-sys-swarm` matrix |
| [deploy/systemd/README.md](deploy/systemd/README.md) | Hardened least-privilege Linux `systemd` units (`CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`, `ExecReload` `SIGHUP`, `ProtectSystem=strict`, local Prometheus `/metrics`) |
| [deploy/k8s/README.md](deploy/k8s/README.md) | Multi-arch `scratch` `Dockerfile` (automated GHCR + SLSA provenance on `v*` tags via `.github/workflows/container.yml`; live-verified `38/38` CO-RE programs with `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN` and no `privileged: true`) and hardened Kubernetes `DaemonSet` pack (`CAP_BPF`/`CAP_NET_ADMIN`/`CAP_PERFMON`/`CAP_NET_RAW`, Secret-backed keys, `/healthz`, Prometheus scrape), including the audit-first `deploy/k8s/daemonset-sys.yaml` (`CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN`/`DAC_OVERRIDE`/`SYS_RESOURCE`, Unconfined AppArmor/seccomp for Ubuntu containerd, `/sys/kernel/tracing`, `:9110` metrics Service, cgroup workload enrichment; live-verified on GKE 1.36 `v0.7.0`) |
| [deploy/observability/README.md](deploy/observability/README.md) | Grafana dashboard JSON (`syn4ps3-xdp-v2`, sys panels + unified node selector + `syn4ps3_sys_model_info`) and Prometheus alert rules (`syn4ps3-alerts.yml`, 7 `syn4ps3_sys` alert rules) |
| [deploy/helm/syn4ps3/README.md](deploy/helm/syn4ps3/README.md) | Helm v3 chart (`v0.9.0`) with RBAC, GKE-proven AppArmor/seccomp/caps DaemonSet, byte-synced default model ConfigMap, `helm test` hook Pod, mTLS alert-sink secret mount, `ServiceMonitor`, `PrometheusRule`, CI flag-parity gate, and GHCR OCI publishing |
| [deploy/integrations/elastic/README.md](deploy/integrations/elastic/README.md) | Elastic 9.x ECS template + 3 Elastic Security detection rules NDJSON |
| [deploy/integrations/mcp/README.md](deploy/integrations/mcp/README.md) | 20-tool MCP stdio config + defensive containment runbook |
| [tools/syn4ps3_client.py](tools/syn4ps3_client.py) | Zero-dependency pure-Python 3 `"SYN5"` + SipHash-2-4 client for direct IPv4/IPv6 inference, batching, and authenticated control |
| [docs/USE_CASES.md](docs/USE_CASES.md) | 50 concrete use-cases across 11 domains, capability matrix, and honest architectural boundaries |
| [docs/release.md](docs/release.md) | Signed tag release process, artifact verification, and provenance |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, security scope, and safe harbour |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## License

Go source code, scripts, and documentation are licensed under the **Apache License 2.0** ([LICENSE](LICENSE)). eBPF C programs and verification harnesses under `bpf/` and `verify/` are dual-licensed under **BSD-2-Clause OR GPL-2.0-only** (`SEC("license") = "Dual BSD/GPL"`). See [NOTICE](NOTICE) for full license details and third-party attributions.
