# syn4ps3

**`syn4ps3` runs tiny quantized neural networks directly inside the Linux kernel—with no GPU and zero floating-point math (`float_ops=0`)—to detect and block network attacks at the NIC (XDP) and malicious process behavior on hosts and Kubernetes nodes (eBPF tracepoints + BPF LSM).**

It compiles to a single static Go binary with 38 precompiled CO-RE eBPF programs embedded, ships an audit-first Helm chart and Prometheus/Elastic integrations, exposes a read-only-by-default MCP server for AI agents, and includes a zero-dependency Go SDK (`pkg/syn4ps3`).

---

## What It Does

`syn4ps3` brings three capabilities together in one binary:

### 1. Wire-Speed Network & Flow Defense (XDP)
- Runs quantized fixed-point MLPs directly in the NIC driver hook (`XDP`) over **IPv4 and IPv6** before packets allocate a Linux `sk_buff`.
- **v2 engine (`64 -> 32 -> 16 -> 8` residual GELU MLP)** hosts up to **8 live models** with zero-downtime hot-swaps, tracks per-source-IP flow behavior (`v2_flow_tcp_logiat_v1`, 60s counter decay + 60s cached `DROP` TTL) in kernel LRU maps, and autonomously drops malicious flows (`port_scan`, `burst_ddos`, `dns_amp`, `c2_beacon`, `ai_attacker`, etc.) while honoring live CIDR allowlists. The bundled port-invariant AI-attacker model ([testdata/v2_ai_attacker_model.json](testdata/v2_ai_attacker_model.json), [docs/AI_ATTACKER_MODEL.md](docs/AI_ATTACKER_MODEL.md)) achieves **99.951%** INT8 accuracy (`0.0043%` benign FP across 9 profiles incl. HTTP/2 & QUIC/HTTP3) and dropped **99.99%** of live agentic attacker packets (`omp`, `r3dfr0g`) with **0** benign HTTP failures.
- **Hot-pluggable eBPF modules** (`mod_entropy_probe`, `mod_pattern_guard`, `mod_xor_cipher`, `mod_latency_beacon`) load into 8 runtime slots without detaching XDP.
- **XDP-to-XDP forwarding** chains inference directly between nodes across L2 and strict `rp_filter=1` L3 networks (`bpf_fib_lookup` + zero-drop cold-ARP fallback).
- **v1 compact engine (`16 -> 8 -> 4`)** supports lightweight scoring, 2-node chained inference, and SmartNIC hardware offload (`XDP_FLAGS_HW_MODE`).

### 2. Host & Container Behavioral Security (`sys`)
- Attaches **24 CO-RE eBPF programs** (14 tracepoints + `fentry/commit_creds` + 9 optional synchronous BPF LSM hooks) to score live Linux processes across **8 behavioral classes**:
  `benign_sys`, `priv_escalation`, `mem_corruption`, `code_injection`, `fileless_exec`, `container_escape`, `kernel_tamper`, `cred_exfil_shell`.
- **Safe by default**: starts in `audit` mode, hard-exempts PID 1, kernel threads, and itself in kernel space, and lets you scope enforcement by cgroup, PID, comm, or immutable executable `(dev, ino)` inode.
- **Kubernetes-native**: `--k8s-auto` enriches alerts with pod/container/image metadata and routes individual pods to distinct model slots (`0..3`) and enforcement policies via `syn4ps3.66723067.io/*` annotations.
- **Staged Autopilot**: `--autopilot` soaks workloads in audit mode, auto-allowlists observed benign binaries by `(dev, ino)`, promotes clean cgroups to LSM enforcement, and reverts to audit if denies spike.
- **SIEM-ready alerts & closed-loop defense**: streams wall-clock UTC **Elastic ECS 8.11**, **OCSF v1.1**, or JSON alerts with process ancestry (`/proc` lineage) through a disk-spooled non-blocking HTTP/mTLS sink (`webhook`, `elastic-bulk`, `otlp`), and exchanges timed peer quarantines bidirectionally with XDP.
- **Signed models & proven calibration**: supports fail-closed Ed25519 `"SYNS"` v2 model signatures with monotonic anti-rollback epochs and canary auto-rollback. The bundled IAT-invariant Slot 0 model (`testdata/v2_sys_model.json`) achieves **0.00% (`0/500`)** blind benign false positives and catches **5/5** unseen OOD attacks (`memfd`, `unshare`, slow-drip cred-exfil, `ptrace`, `io_uring`) on Linux 7.0 (`make eval-sys-blind`).

### 3. Peer Mesh, Go SDK & AI Agent Bridge (MCP)
- **MCP JSON-RPC 2.0 server (`syn4ps3 mcp-serve`)** exposes **20 tools** (14 swarm + 6 host-security) to LLMs and automation over stdio—**read-only by default** with structured JSON audit logs.
- **Self-healing binary mesh (`"SYNK"`)** synchronizes replicated KV state, quorum lease locks, and multi-KB binary blobs/models across nodes with SipHash-2-4 authentication and anti-entropy repair.
- **Zero-dependency Go SDK (`pkg/syn4ps3`)** and **pure-Python client ([tools/syn4ps3_client.py](tools/syn4ps3_client.py))** let applications score vectors, train/quantize models, and control nodes from Linux, macOS, or Windows.

---

## Capabilities at a Glance

| Area | What you can do | Key commands / manifests |
| --- | --- | --- |
| **Network ML (XDP)** | Line-rate packet/flow classification (`78k–82k infer/s`, `21–49 µs` p50), inline `XDP_DROP`, CIDR allowlists, dynamic DPI/entropy plugins | `v2-serve`, `v2-serve-udp`, `v2-swap`, `v2-allowlist`, `v2-flows`, `serve` |
| **Host & Container Guard** | Kernel-level anomaly detection across 8 threat classes, audit-first rollout, per-cgroup/pod multi-model routing, autopilot, ECS/OCSF mTLS sink | `sys-serve`, `sys-watch`, `sys-policy`, `sys-cg-policy`, `sys-allowlist`, `sys-quarantine` |
| **Train & Quantize** | Train on CSV/JSON/PCAP or import PyTorch (`.pt`) / NumPy (`.npz`) models into bit-exact `int8` kernel weights | `v2-extract-pcap`, `v2-train`, `v2-quantize`, `sys-record`, `sys-train`, `tools/qat_v2.py` |
| **Fleet & AI Control** | Distribute signed models, coordinate quorum locks/KV, or drive nodes safely from an LLM via 20 MCP tools | `swarm-node`, `swarm-exec`, `mcp-serve`, `sys-sign`, `sys-verify-sig` |
| **Deploy & Observe** | Zero-touch Helm v3 chart (OCI), least-privilege K8s/systemd packs, Prometheus `/metrics`, Grafana dashboard, Elastic Security rules | [deploy/helm/syn4ps3](deploy/helm/syn4ps3/README.md), [deploy/systemd](deploy/systemd/README.md), [deploy/observability](deploy/observability/README.md) |

---

## Quick Start

### Try it in 60 seconds (unprivileged, Linux / macOS / Windows)

```bash
# Build from source (Go 1.27.3+, no Clang required — precompiled CO-RE eBPF objects are embedded)
go build -o bin/syn4ps3 ./cmd/syn4ps3

# 1. Audit all 38 embedded CO-RE eBPF programs (.BTF, .BTF.ext, float_ops=0)
./bin/syn4ps3 verify

# 2. Run the kernel-event behavioral guard demo (10 scenarios, bit-exact int8 inference)
go run ./examples/05-kernel-event-guard --weights testdata/v2_sys_model.json

# 3. Run userspace UDP inference and check bit-exact parity
./bin/syn4ps3 serve-udp --listen 127.0.0.1:19999 --weights testdata/weights_trained.json &
SRV_PID=$!
./bin/syn4ps3 send --addr 127.0.0.1:19999 --samples testdata/samples_trained.json --weights testdata/weights_trained.json
kill "${SRV_PID}"
```

### Deploy on Kubernetes (zero-touch Helm v3, audit-first)

The chart bundles the calibrated default host-event model and starts in safe `audit` mode with ECS alerts, process lineage, and live pod enrichment:

```bash
helm install syn4ps3 oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3 \
  --version 0.9.1 --namespace syn4ps3 --create-namespace

# Verify /healthz and live kernel event metrics
helm test syn4ps3 --namespace syn4ps3
```

See [deploy/helm/syn4ps3/README.md](deploy/helm/syn4ps3/README.md) for GitOps pod annotations (`syn4ps3.66723067.io/*`), Autopilot, mTLS alert sinks, and `kube-prometheus-stack` monitoring.

### Run on a Linux host (audit-first)

```bash
# Start the host/kernel-event guard in audit mode with Prometheus metrics on :9110
sudo ./bin/syn4ps3 sys-serve --weights testdata/v2_sys_model.json --enforce audit --metrics-listen 127.0.0.1:9110

# In another terminal, stream alerts or inspect live stats
sudo ./bin/syn4ps3 sys-watch --alert-format ecs --lineage
sudo ./bin/syn4ps3 sys-stats
```

### Bring your own data or PyTorch model

```bash
# Option A: Train directly from a .pcap capture or labeled CSV/JSONL
./bin/syn4ps3 v2-extract-pcap --in ./capture.pcap --out ./flows.csv --ip-labels 10.0.0.5=benign,10.0.0.9=port_scan
./bin/syn4ps3 v2-train --dataset ./flows.csv --scale zscore --out-weights ./my_xdp.json --out-scaler ./my_scaler.json

# Option B: Train a defensive ai_attacker XDP blocking model directly from an AI attacker PCAP (class 1 = 0x02)
./bin/syn4ps3 v2-train-ai-attacker --attack-pcap ./attacker.pcap --out-weights ./ai_attacker_xdp.json --out-dataset ./ai_dataset.csv

# Option C: Export a PyTorch (.pt) or NumPy (.npz) model and quantize for XDP/kernel execution
make python-env   # optional CPU-only .venv with torch + numpy
.venv/bin/python tools/export_weights.py --arch v2 --in ./model.pt --out /tmp/float.json
./bin/syn4ps3 v2-quantize --in /tmp/float.json --calib ./flows.csv --out-weights ./my_xdp.json
```

---

## Install & Platform Support

### Prebuilt release binaries

Download a verified binary from [GitHub Releases](https://github.com/fr0g-66723067-io/syn4ps3/releases):

```bash
VERSION=v0.9.1
OS=linux   # linux | darwin | windows
ARCH=amd64 # amd64 | arm64 (windows: amd64)
BASE="https://github.com/fr0g-66723067-io/syn4ps3/releases/download/${VERSION}"

curl -fsSLO "${BASE}/syn4ps3_${VERSION}_${OS}_${ARCH}"
curl -fsSLO "${BASE}/SHA256SUMS"
grep "syn4ps3_${VERSION}_${OS}_${ARCH}" SHA256SUMS | sha256sum -c -
chmod +x "syn4ps3_${VERSION}_${OS}_${ARCH}"
"./syn4ps3_${VERSION}_${OS}_${ARCH}" version
```

### Build from source

Only **Go `1.27.3+`** (`CGO_ENABLED=0`) is needed (`make build` or `go build -o bin/syn4ps3 ./cmd/syn4ps3`). To recompile the eBPF C sources (`bpf/*.c`) on Linux, install `clang` + `bpftool` and run `make generate`.

### Platform & Kernel Compatibility Matrix

| Target | CLI, SDK, Trainers, `*-serve-udp`, `mcp-serve`, Static `verify` | Linux Kernel eBPF / XDP / LSM Runtime |
| --- | --- | --- |
| `linux/amd64` | Full | Full (`CONFIG_DEBUG_INFO_BTF=y`; verified across Linux `5.14` RHEL 9 backport through `7.0`) |
| `linux/arm64` | Full | Full CO-RE little-endian (verified on `aarch64` Linux `6.8.0-147-generic` QEMU: 38/38 programs + 24/24 BPF tests) |
| `darwin/amd64`, `darwin/arm64`, `windows/amd64` | Full | Userspace only (kernel attach commands return `ErrLinuxOnly`) |

Verified Linux kernel matrix (live `syn4ps3 verify` + 24-test `BPF_PROG_TEST_RUN` + `LoadAndAttachSys` suite):

| Distro | Arch | Kernel | BPF LSM | `syn4ps3 verify` | `bpf.test` |
| --- | --- | --- | :---: | :---: | :---: |
| Ubuntu 26.04 | `x86_64` | `7.0.0-48-generic` | Enabled | **38/38** (`float_ops=0`) | **24/24 PASS** |
| Debian 13 (trixie) | `x86_64` | `6.12.111+deb13-cloud-amd64` | Enabled | **38/38** (`float_ops=0`) | **24/24 PASS** |
| Alpine Linux 3.22 | `x86_64` | `6.12.110-0-virt` | Optional (absent in `-virt`) | **29/38** + 9 LSM skipped | **24/24 PASS** |
| Ubuntu 24.04.5 LTS | `x86_64` | `6.8.0-142-generic` | Boot opt-in (`lsm=...,bpf`) | **38/38** (`float_ops=0`) | **24/24 PASS** |
| Ubuntu 24.04 LTS | `arm64` | `6.8.0-147-generic` (QEMU) | Boot opt-in | **38/38** (`float_ops=0`) | **24/24 PASS** |
| Rocky Linux 9.8 (RHEL 9) | `x86_64` | `5.14.0-687.10.1.el9_8.0.1` | Enabled | **38/38** (`float_ops=0`) | **24/24 PASS** |

---

## Go SDK & Runnable Examples

Import `github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3` in any Go module (**100% Go stdlib, zero third-party dependencies**, cross-OS). It includes dual-stack IPv4/IPv6 inference and control clients, Swarm Coordinator RPCs, userspace v1/v2 servers, PCAP/PCAPNG flow extraction, trainers/quantizers, and Ed25519 `"SYNS"` v1/v2 model signing and fail-closed anti-rollback verification (`SignSysModelWithEpoch` / `VerifySysModelWithEpoch`):

```go
// Sign and verify a quantized model with monotonic anti-rollback epoch:
pub, priv, _ := syn4ps3.GenerateSysModelKeypair()
env, _ := syn4ps3.SignSysModelWithEpoch(model, priv, 3)
verified, epoch, sha256Hex, err := syn4ps3.VerifySysModelWithEpoch(env, pub, 3)

// Run line-rate v2 inference over UDP:
cl, err := syn4ps3.DialV2("10.99.7.2:9998", 250*time.Millisecond, 2, 1)
if err != nil {
	panic(err)
}
defer cl.Close()

var x [syn4ps3.V2InDim]int8
item, rtt, err := syn4ps3.InferV2(context.Background(), cl, 0, x)
```

Five self-contained examples run unprivileged on any OS and switch to live Linux XDP/eBPF with a flag:

| Example | What it shows | Run |
| --- | --- | --- |
| [01-pytorch-xdp-classifier](examples/01-pytorch-xdp-classifier/README.md) | PyTorch training -> export -> `v2-quantize` -> batched Go SDK inference & policy drop | `./examples/01-pytorch-xdp-classifier/run.sh` |
| [02-adaptive-controller](examples/02-adaptive-controller/README.md) | Authenticated closed-loop Observe -> Decide -> Act controller with atomic slot flips | `go run ./examples/02-adaptive-controller` |
| [03-mcp-edge-swarm](examples/03-mcp-edge-swarm/README.md) | Go MCP JSON-RPC 2.0 client driving `mcp-serve` (read-only guard, audit logs, live swarm) | `go run ./examples/03-mcp-edge-swarm` |
| [04-pcap-to-xdp-defense](examples/04-pcap-to-xdp-defense/README.md) | PCAP capture -> feature extraction -> PyTorch QAT -> `v2-serve-udp` + Prometheus `/metrics` | `./examples/04-pcap-to-xdp-defense/run.sh` |
| [05-kernel-event-guard](examples/05-kernel-event-guard/README.md) | Host/kernel-event 8-class behavioral guard (`sys-train` -> `sys-serve` -> live policy/allowlists) | `./examples/05-kernel-event-guard/run.sh` |

---

## Safety & Security Defaults

- **Audit-first host protection**: `sys-serve` defaults to `audit` mode; active blocking (`lsm`, `signal-stop`, `signal-kill`) is opt-in, PID 1 / kthreads / self are hard-exempted in kernel space, allowlists support immutable `(dev, ino)` binary identities, and `sys-policy --enforce audit` reverts enforcement live without detaching eBPF.
- **No accidental dev keys**: authenticated control, swarm, and MCP commands refuse to start without a non-zero 128-bit SipHash-2-4 key (`--auth-key-file` or `SYN4PS3_AUTH_KEY`) unless `--insecure-dev-key` is passed explicitly. Zero-downtime key rotation works via `SIGHUP` or `v2-rotate-key`.
- **Read-only MCP by default**: `mcp-serve` blocks all mutating tools/operations unless `--allow-mutations` or an explicit `--tools` allowlist is configured, and writes JSON audit logs to `stderr`.
- **Fail-closed signed models**: `"SYNS"` v2 envelopes verify Ed25519 signatures and monotonic anti-rollback epochs (`--sys-model-pubkey`, `--min-epoch`), with automatic canary rollback on LSM deny spikes.
- **Kernel-enforced filesystem sandbox**: `swarm-node` restricts file and blob operations to `--root` via Go's `os.Root` (`openat2`) with a 64 MiB quota.

---

## Verification & Benchmarks

```bash
make test             # unprivileged Go -race unit suite
make verify           # Clang Static Analyzer + UBSan/ASan + Linux kernel verifier (38 CO-RE programs)
make verify-arm64     # ARM64 Linux 6.8 QEMU proof (38 CO-RE programs + 24 BPF tests)
make test-sys         # live host/kernel-event E2E suite
make test-sys-redteam # red-team checks (LRU churn, slow-drip OCSF, SYNS v2 epoch, cg-policy, quarantine, io_uring)
make eval-sys-blind   # independent blind benchmark (benign soak, autopilot, 5 unseen OOD attacks, ECS sink)
make test-v2          # 2-netns native XDPDriverMode inline-defense & throughput suite
make test-swarm       # 3-netns XDP + MCP + cold-ARP + 30% packet-loss chaos suite
make vm-up               # boot isolated 2-VM QEMU/KVM lab (source + target on eth-lab) for capture & XDP testing
make vm-isolate          # block guest internet/host egress via QEMU restrict=on while keeping eth-lab + SSH
make vm-expose           # temporarily restore guest outbound internet for package/setup work
make vm-down             # stop the 2-VM lab (make vm-clean removes overlays/state)
make vm-web-up           # boot separate 2-VM benign web-framework lab (.vmlab-web/, Nginx H2/H3 + Flask)
make vm-web-capture-benign # capture multi-profile benign PCAPs (H2, API burst, SSE, NAT pool, hard negatives)
make vm-web-verify-live  # live driver-mode XDP + sys-serve benign soak & TTL probation verification
make vm-web-down         # stop the benign web lab (make vm-web-clean removes overlays/captures)
```

See [docs/CLI_AND_MCP.md](docs/CLI_AND_MCP.md#5-verification-testing--measured-performance) for the full `Makefile` target list and measured Linux 7.0 latency/throughput numbers.

---

## Documentation

| Guide | What's inside |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System topology diagram, XDP & host-event internals, all 38 CO-RE programs, BPF maps, and cryptographic boundaries |
| [docs/AI_ATTACKER_MODEL.md](docs/AI_ATTACKER_MODEL.md) | Bundled port-invariant (`f7`-masked) INT8 XDP AI-attacker model: corpus, QAT methodology, offline/live `.vmlab` metrics, and deployment |
| [docs/CLI_AND_MCP.md](docs/CLI_AND_MCP.md) | Complete reference for all 49 CLI commands, 20 MCP tools, 4 eBPF plugins, `Makefile` suites, and benchmarks |
| [docs/PROTOCOLS.md](docs/PROTOCOLS.md) | Wire layouts for `"SYN4"`, `"SYN5"`, `"SWR1"`, and `"SYNK"`, SipHash-2-4 domains, and kernel ring buffers |
| [docs/USE_CASES.md](docs/USE_CASES.md) | 50 concrete use cases across 11 domains plus honest architectural boundaries |
| [deploy/helm/syn4ps3/README.md](deploy/helm/syn4ps3/README.md) | Zero-touch Helm v3 chart (OCI), GitOps pod annotations, Autopilot, mTLS sink, and Prometheus Operator setup |
| [deploy/k8s/README.md](deploy/k8s/README.md) | Multi-arch `scratch` container image and raw Kubernetes `DaemonSet` manifests (XDP & `sys`) |
| [deploy/systemd/README.md](deploy/systemd/README.md) | Least-privilege Linux `systemd` units for `v2-serve`, `swarm-node`, and `sys-serve` |
| [deploy/observability/README.md](deploy/observability/README.md) | Grafana dashboard JSON and Prometheus alert rules |
| [deploy/integrations/elastic/README.md](deploy/integrations/elastic/README.md) | Elastic 9.x ECS index template and 3 Elastic Security detection rules |
| [deploy/integrations/mcp/README.md](deploy/integrations/mcp/README.md) | MCP agent stdio profiles (read-only & containment) and incident-response runbook |
| [tools/syn4ps3_client.py](tools/syn4ps3_client.py) | Zero-dependency pure-Python 3 `"SYN5"` client for IPv4/IPv6 inference and authenticated control |
| [docs/release.md](docs/release.md) | Signed tag release workflow and artifact verification |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and security scope |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## License

Go source code, scripts, and documentation are licensed under the **Apache License 2.0** ([LICENSE](LICENSE)). eBPF C programs and verification harnesses under `bpf/` and `verify/` are dual-licensed under **BSD-2-Clause OR GPL-2.0-only** (`SEC("license") = "Dual BSD/GPL"`). See [NOTICE](NOTICE) for full license details and third-party attributions.
