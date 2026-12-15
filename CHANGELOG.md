# Changelog

All notable changes to syn4ps3 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
signed annotated tags (`vX.Y.Z`).

## [Unreleased]

## [0.6.0] - 2026-12-15

### Added

- **In-kernel host & kernel-event CO-RE neural engine (`syn4ps3 sys`, 23 programs / 37 total CO-RE programs, 14 BPF maps, `float_ops=0`)**:
  Reuses the quantized `64 -> 32 -> 16 -> 8` residual-GELU MLP (`bpf/v2_core.h`, 2,688 MACs) across
  14 Tier-1 tracepoints/`fentry` hooks (`sched_process_{fork,exec,exit}`, `signal_generate`,
  `fentry/commit_creds`, `sys_enter_{mprotect,memfd_create,ptrace,unshare,bpf,userfaultfd,setns,io_uring_setup,process_vm_writev}`)
  and 9 optional synchronous BPF LSM hooks (`bprm_check_security`, `file_mprotect`, `mmap_file`,
  `task_fix_setuid`, `ptrace_access_check`, `file_open`, `socket_connect`, `bpf`,
  `kernel_module_request`), verified on both x86_64 Linux 7.0 (`stack <= 72 B`,
  `processed <= 80,415`) and real aarch64 Linux 6.8 QEMU (`ARM64_KERNEL_PROOF_OK`, 37/37 CO-RE +
  22/22 `bpf.test`).
- **Two-stage fast pre-filter & evasion hardening (`bpf/sys_core.h`, `bpf/sys_v2.c`, `make bench-sys`)**:
  Added `(dev, ino)` binary identity allowlist (`sys_allow_inode_map` defeating `prctl(PR_SET_NAME)`
  spoofing), decayed parent->child + per-cgroup shared taint (`sys_cgroup_map`), IPv6
  `socket_connect` peer tracking inside 128-byte `sys_event`, `--eval-stride` gating, and
  `--fast-filter=true` risk-delta pre-filtering delivering 6.18x–6.44x lower median syscall latency
  on Linux 7.0 (`socket_connect_lo` 13.2 us -> 2.14 us, `mprotect_rw_rx` 54.7 us -> 8.49 us,
  `eval_count` 8,971 -> 1,140, `ring_drop=0`).
- **Bidirectional XDP <-> Host correlation & timed quarantine (`internal/bpf/sys_loader.go`, `syn4ps3 sys-quarantine`, MCP `sys_quarantine`)**:
  Host high-confidence alerts quarantine peers into pinned XDP `v2_flow_map` (`V2_VERDICT_DROP`)
  with `--quarantine-ttl` auto-expiry; XDP drops sync back into pinned `sys_suspect_peer_map` so
  `sys_lsm_socket_connect` immediately taints local processes contacting flagged peers.
- **Ed25519 signed `"SYNS"` `sys_model` envelopes, Swarm `SYNK` `BlobKindSysModel`, & canary auto-rollback (`internal/nn/sys_sign.go`, `internal/swarm/worker.go`)**:
  Added `BlobKindSysModel = 2` (`kind="sys_model"`) distributed 2,928-byte host-model hot-swap,
  fail-closed Ed25519 `"SYNS"` verification (`sys-keygen`, `sys-sign`, `sys-verify-sig`,
  `--sys-model-pubkey`), Prometheus `syn4ps3_sys_model_info{sha256}` /
  `syn4ps3_sys_canary_rollback_total`, and post-swap canary soak auto-rollback on `lsm_deny` spikes.
- **Real workload + adversarial replay corpus, PyTorch QAT calibration & confusion-matrix CI gates (`make eval-sys-corpus`, `testdata/v2_sys_{benign_baseline,real_corpus}.csv`, `internal/nn/sys_calibration_test.go`)**:
  Captured 600 workstation benign vectors + 942 real workload and adversarial Linux 7.0 kernel
  vectors across 7 classes; PyTorch QAT recalibration raised unseen held-out real attack recall
  from 0.00% to 95.83%–100.00% with 0/72 (0.000%) unseen benign FP, 0/600 (0.000%) workstation
  benign FP, and 640/640 (100.00%) unseen synthetic 8-class recall.
- **Kubernetes workload enrichment, DaemonSet, observability & SDK example (`internal/sysmeta/`, `deploy/k8s/daemonset-sys.yaml`, `deploy/observability/`, `examples/05-kernel-event-guard/`)**:
  Added cgroup-to-pod/container resolver (`--cgroup-root`, `--k8s-pod-meta`), audit-first K8s
  `DaemonSet` + `scratch` image verified live with `--cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN`,
  Grafana `sys` panels, 7 Prometheus `syn4ps3_sys` alert rules, 13 `sys-*` CLI subcommands (48 total),
  5 host-guard MCP tools (19 total), and runnable SDK example 05 (`10/10 PASS`).

## [0.5.0] - 2026-12-14

### Added

- **Inline-defense IPv4 & IPv6 LPM CIDR allowlist (`BPF_MAP_TYPE_LPM_TRIE`, `syn4ps3 v2-allowlist`, `--allowlist-cidrs`)**:
  Added `v2_allow4_map` and `v2_allow6_map` (4,096 prefixes each, `BPF_F_NO_PREALLOC`) checked in
  `bpf/xdp_v2.c` before autonomous inline ML drops so allowlisted management/infrastructure CIDRs
  always `XDP_PASS` (including instant live rescue of previously dropped IPs without detaching XDP),
  with live add/del/list APIs (`internal/bpf/v2_loader.go`), CLI management (`syn4ps3 v2-allowlist`),
  and Prometheus metric `syn4ps3_v2_allowlist_pass_total` (`TestXDPV2LPMAllowlistIPv4AndIPv6`).
- **Collision-free 128-bit IPv6 flow keys & IPv6 `OP_FLOW_RESET` (`bpf/v2_core.h`, `bpf/xdp_v2.c`, `internal/wire/v2.go`, `tools/syn4ps3_client.py`)**:
  Replaced 32-bit XOR-folded `v2_flow_map` keys with 20-byte `struct v2_flow_key` (`{family, addr[16]}`)
  so IPv4 and IPv6 flows are collision-free and rendered accurately by `syn4ps3 v2-flows`, added
  explicit IPv6 target addressing to `OP_FLOW_INFER` (`body[4]=6`) and `OP_FLOW_RESET` (`body[16]=6`),
  and wired SipHash-authenticated `OP_FLOW_RESET` directly over IPv6 (`TestXDPV2CollisionFreeIPv6FlowKeyAndReset`).
- **Automated multi-arch GHCR container publish workflow with SLSA provenance (`.github/workflows/container.yml`)**:
  SHA-pinned workflow publishing `linux/amd64` and `linux/arm64` `scratch` images to
  `ghcr.io/fr0g-66723067-io/syn4ps3` on `v*` tags (`vX.Y.Z`, `vX.Y`, `latest`) with
  `actions/attest-build-provenance` SLSA attestation.

## [0.4.0] - 2026-12-14

### Added

- **Zero-downtime dual-key rotation & `SIGHUP` live reload (`bpf/v2_core.h`, `bpf/xdp_v2.c`, `internal/bpf/v2_loader.go`, `internal/server/v2_udp.go`, `internal/swarm/{kv_mesh,worker}.go`, `syn4ps3 v2-rotate-key`)**:
  Added a previous-key grace slot (`prev_auth_k0`, `prev_auth_k1`) in `v2_ctrl_map`, `V2UDPServer`,
  and the `"SYNK"` peer mesh so incoming authenticated control, Hop-2 forward, and mesh frames
  signed with the outgoing key continue to verify while replies sign with the new active key.
  `v2-serve`, `v2-serve-udp`, and `swarm-node` rotate keys and atomically hot-swap models in
  place on `SIGHUP` (`ExecReload=/bin/kill -HUP $MAINPID` in `deploy/systemd/`), and
  `syn4ps3 v2-rotate-key [--clear-grace]` manages pinned maps directly.
- **Full IPv6 `OP_SWARM_FORWARD` + `AF_INET6` FIB lookup (`bpf/xdp_v2.c`, `bpf/bpf_compat.h`, `internal/bpf/{plugins,types}.go`, `cmd/syn4ps3/swarm.go`)**:
  Extended `v2_peer_route`, `v2_fwd_fallback` (300 B dual-stack IPv4/IPv6 ringbuf record),
  `V2_FWD_COORD_MARKER_V6` (`0x56`), and authenticated `V2_DOMAIN_FWD` MACs (120 B, covering the
  16-byte IPv6 coordinator return address in `body[92..107]`) for zero-copy 2-node IPv6 neural
  forwarding via `bpf_fib_lookup(AF_INET6)` with RFC 8200 mandatory UDP checksums and dual-stack
  cold-neighbor fallback (`TestXDPV2IPv6SwarmForwardHop1AndHop2`).
- **Multi-arch `scratch` container image (`Dockerfile`, `.dockerignore`) & Kubernetes `DaemonSet` pack (`deploy/k8s/`)**:
  4.2 MB static `scratch` container image plus least-privilege Kubernetes manifests
  (`namespace.yaml`, `daemonset.yaml`, `service-metrics.yaml`, `README.md`) using `CAP_BPF`,
  `CAP_NET_ADMIN`, `CAP_PERFMON`, and `CAP_NET_RAW` (`privileged: false`,
  `readOnlyRootFilesystem: true`, `0400` Secret-mounted key, `/healthz` probes, and Prometheus
  scrape annotations). Also added `CAP_PERFMON` to `deploy/systemd/*.service`.
- **Zero-dependency pure-Python `"SYN5"` client (`tools/syn4ps3_client.py`, `tools/test_syn4ps3_client.py`)**:
  Pure Python 3 stdlib client implementing bit-exact 272-byte `"SYN5"` framing and
  domain-separated SipHash-2-4 authentication over IPv4 and IPv6 (`ping`, `stats`, `infer`,
  `batch_infer`, `policy_enforce`, `flow_infer`, `set_policy`, `weight_delta`, `flow_reset`),
  verified against live Go `v2-serve-udp`.
- **Reproducible `v2` IPv4/IPv6 benchmark harness (`scripts/bench_v2_netns.sh`, `make bench-v2`) & native `linux/arm64` CI (`.github/workflows/ci.yml`)**:
  Added apples-to-apples native `XDPDriverMode` vs userspace Go UDP benchmarks across IPv4 and
  IPv6 (`batch=1` and `batch=4`) plus a native `ubuntu-24.04-arm` CI job running `sudo syn4ps3 verify`
  and `go test ./internal/bpf/...` directly on ARM64 Linux.

### Fixed

- **Per-CPU `sc->is_ipv6` reset on IPv4 swarm paths (`bpf/xdp_v2.c`)**: explicitly cleared
  `sc->is_ipv6 = 0` on IPv4 `OP_SWARM_INTENT` and `OP_SWARM_FORWARD` so IPv4 packets arriving on
  a CPU immediately after an IPv6 packet cannot observe stale IPv6 scratchpad state.

## [0.3.0] - 2026-12-14

### Added

- **Zero-dependency pure-stdlib `pkg/syn4ps3` SDK**: Decoupled `internal/swarm` and
  `pkg/syn4ps3` from `internal/bpf` via `internal/wire/telemetry.go` and `swarm.Runner`,
  eliminating `github.com/cilium/ebpf` and `golang.org/x/sys` from external Go SDK
  consumers' `go.mod` files (enforced in CI).
- **Pure-Go PCAP & PCAPNG flow extractor (`internal/nn/pcap.go`, `syn4ps3 v2-extract-pcap`, `pkg/syn4ps3.ExtractPcapFile`)**:
  Reads classic libpcap (`.pcap`, LE/BE, us/ns) and PCAPNG (`.pcapng`, SHB/IDB `if_tsresol`/EPB/SPB,
  Ethernet+VLAN/Raw/Linux SLL/SLL2, IPv4 & IPv6) captures and emits labeled 64-D v2 flow datasets
  (`.csv`, `.jsonl`, `.json`, with `--append` and per-source-IP `--ip-labels`) matching
  `bpf/xdp_v2.c` `v2_track_live_flow()` + `v2_flow_to_features()`.
- **IPv6 v2 XDP & dual-stack UDP data plane (`bpf/xdp_v2.c`, `internal/client/v2.go`, `internal/server/v2_udp.go`)**:
  Added `ETH_P_IPV6` (`0x86DD`) handling in `xdp_v2_entry` and `xdp_v2_layer3` for `"SYN5"`
  inference/batch/policy/flow/ping/stats with mandatory RFC 8200 IPv6 UDP checksums
  (`v2_swap_and_csum_v6`) and live IPv6 flow tracking (`v2_track_live_flow_v6`), plus dual-stack
  IPv4/IPv6 UDP support in `V2Client` and `V2UDPServer` (`TestXDPV2IPv6InferBatchPolicyAndFlow`,
  `TestV2UDPServerIPv6Loopback`).
- **Key generation CLI (`syn4ps3 keygen`)**: generates cryptographically random non-zero
  128-bit SipHash-2-4 keys atomically into `0600` files (`--out`, refusing overwrite without
  `--force`) or `--stdout`.
- **Prometheus / OpenMetrics exporter (`internal/metrics/prometheus.go`, `--metrics-listen`) & Observability Pack (`deploy/observability/`)**:
  Zero-dependency `/metrics` (`0.0.4`) and `/healthz` HTTP server wired into `v2-serve`,
  `v2-serve-udp`, and `swarm-node`, paired with a ready-to-import Grafana dashboard JSON
  (`syn4ps3-grafana-dashboard.json`, `uid: syn4ps3-xdp-v2`) and Prometheus alerting rules
  (`syn4ps3-alerts.yml`).
- **Hardened `systemd` deployment templates (`deploy/systemd/`) & Example 03 live XDP runner**:
  Least-privilege `CAP_BPF` + `CAP_NET_ADMIN` service units (`syn4ps3-v2.service`,
  `syn4ps3-swarm.service`) and `examples/03-mcp-edge-swarm/run_live_xdp.sh` verifying all 6
  live MCP swarm tools plus `/metrics` scraping against 2 native `XDPDriverMode` nodes.
- **PyTorch Quantization-Aware Training helper (`tools/qat_v2.py`) & Example 04 (`examples/04-pcap-to-xdp-defense/`)**:
  Straight-Through Estimator (STE) symmetric `int8` QAT module (`Syn4ps3V2QATMLP`) matching
  `bpf/v2_core.h` plus a full runnable PCAPNG -> `v2-extract-pcap` -> QAT -> `v2-quantize`
  -> `v2-serve-udp --metrics-listen` -> Go SDK scoring + `/metrics` example.
- **Live `linux/arm64` QEMU kernel verification (`scripts/verify_arm64_qemu.sh`, `make verify-arm64`)**:
  Boots an official Ubuntu 24.04 `linux/arm64` BTF-enabled kernel (`6.8.0-147-generic`) under
  `qemu-system-aarch64` to verify all 14 CO-RE eBPF programs and all 9 `BPF_PROG_TEST_RUN` tests
  natively on `aarch64`.

### Fixed

- **Linux `<= 6.8` eBPF verifier compatibility (`bpf/xdp_v2.c`)**: Re-parse packet pointers
  on the `OP_PLUGIN_EXEC` `bpf_tail_call` empty-slot fallthrough path so Linux `5.17`–`6.8`
  eBPF verifiers (caught during live `linux/arm64` 6.8 kernel testing) accept `xdp_v2_entry`
  cleanly alongside Linux `7.0`.

## [0.2.0] - 2026-12-14

### Added

- **Bring-Your-Own-Dataset training pipeline (`internal/nn/dataset.go`, `train --dataset`, `v2-train --dataset`)**:
  Load custom labeled CSV, JSON array, or JSONL/NDJSON datasets (bounded to 64 MiB),
  fit and persist serializable `Scaler` transforms (`auto`, `none`, `maxabs`, `minmax`,
  `zscore`) via `--out-scaler`, map string class labels via `--labels`, and perform
  deterministic stratified train/test splits via `--split`.
- **External float-weight quantization (`internal/nn/quantize.go`, `quantize`, `v2-quantize`, `tools/export_weights.py`)**:
  Quantize externally trained float64 v1 (`16 -> 8 -> 4`) and v2 (`64 -> 32 -> 16 -> 8`,
  GELU+residual or ReLU-only) weights from PyTorch, NumPy, or JSON into bit-exact XDP
  `int8`/`int32` models with calibration parity metrics (`float_accuracy`, `quant_accuracy`,
  `top1_agreement`, `max_abs_logit_err`), a stdlib-only Python 3 export helper
  (`tools/export_weights.py`), optional CPU-only `torch`/`numpy` environment setup
  (`tools/requirements-export.txt`, `make python-env`), and end-to-end export/quantize
  verification tests (`tools/test_export_weights.py`).
- **Importable cross-OS public Go SDK (`pkg/syn4ps3`)**: Pure-Go (`CGO_ENABLED=0`),
  5-target cross-OS public package exposing `"SYN4"`/`"SYN5"`/`"SWR1"`/`"SYNK"` wire
  framing, SipHash-2-4 key/MAC helpers (`GenerateKey128`, `LoadKeyFile`, `ParseHexKey128`,
  `SipHash24`, `VerifyV2ReplyMAC`), `V1Client`/`V2Client` and high-level v2 helpers
  (`InferV2`, `BatchInferV2`, `PingV2`, `StatsV2`, `FlowInferV2`), `ListenV1UDP`,
  swarm `Coordinator`, dataset/scaler loaders, trainers, and quantizers while keeping
  `internal/bpf` loader internals private.
- **Cross-OS userspace v2 server (`internal/server/v2_udp.go`, `v2-serve-udp`, `syn4ps3.ListenV2UDP`)**:
  Unprivileged pure-Go `"SYN5"` UDP server implementing bit-exact v2 single/4x-batched
  inference, `OP_POLICY_ENFORCE` drops, `OP_PING`, `OP_STATS`, atomic `SwapModel`, and
  SipHash-2-4 authenticated + 64-entry replay-guarded `OP_WEIGHT_DELTA`, `OP_POLICY_SET`,
  and `OP_FLOW_RESET` with full-reply MAC signing (`SignV2ReplyMAC32` / `VerifyV2ControlMAC`).
- **SDK control helpers & CLI float-input scaling (`pkg/syn4ps3/client.go`, `send`, `v2-send`)**:
  Added `PolicyEnforceV2`, `PolicySetV2`, `WeightDeltaV2`, and `FlowResetV2` (with automatic
  reply MAC verification) to `pkg/syn4ps3`, plus `--float-input` + `--scaler` support on
  `syn4ps3 send` and `syn4ps3 v2-send`.
- **Runnable full examples (`examples/`)**:
  - `examples/01-pytorch-xdp-classifier`: PyTorch `64->32->16->8` residual GELU training in
    `.venv` -> `export_weights.py` -> `v2-quantize` -> Go SDK `BatchInferV2` & `PolicyEnforceV2`.
  - `examples/02-adaptive-controller`: Closed-loop SipHash-2-4 authenticated `PolicySetV2`,
    atomic slot-flip `WeightDeltaV2`, replay rejection proof, and `FlowResetV2`.
  - `examples/03-mcp-edge-swarm`: Zero-dependency Go MCP JSON-RPC 2.0 stdio client driving
    `syn4ps3 mcp-serve` in both read-only policy-audit mode and live multi-node XDP swarm mode.
- **Verification & tests**: Added `FuzzParseV2Dataset`, external-module SDK consumer tests
  and runnable `godoc` examples (`pkg/syn4ps3/example_test.go`), CLI BYO-dataset/quantize
  tests, and privileged Linux kernel `BPF_PROG_TEST_RUN` parity coverage
  (`TestXDPV2BYODatasetAndQuantizedParity`) for BYO-trained and externally quantized v2 models.

## [0.1.0] - 2026-12-09

### Added

- **v1 XDP ML engine (`bpf/xdp_nn.c`)**: 2-layer fixed-point ReLU MLP (`16 -> 8 -> 4`,
  160 MACs, `float_ops=0`), atomic double-buffered hot-swap, composite `(src_ip, src_port)`
  LRU dedup/replay cache, 2-node chained `bpf_redirect` inference, 256 KiB ringbuf
  telemetry, and SmartNIC `xdp_nn_offload_prog` (`netdevsim` verified).
- **v2 4-stage tail-call ML engine (`bpf/xdp_v2.c`)**: 3-layer residual quantized-GELU
  MLP (`64 -> 32 -> 16 -> 8`, 2,688 MACs, up to 4x batched), 8 concurrent double-buffered
  models, pure-integer Softmax confidence LUT, live per-flow LRU tracking and autonomous
  inline `XDP_DROP` defense, and closed-loop `v2-adapt`.
- **Dynamic hot-pluggable eBPF kernel modules (`bpf/xdp_plugins.c`)**: 8 runtime slots
  loading 4 independently verified CO-RE modules (`mod_entropy_probe`, `mod_xor_cipher`,
  dual-signature `mod_pattern_guard`, `mod_latency_beacon`) with zero XDP detach.
- **Zero-copy XDP-to-XDP forwarding (`OP_SWARM_FORWARD`)**: L2 and strict `rp_filter=1`
  L3 forwarding via `bpf_fib_lookup()` with Hop-1/Hop-2 domain-separated SipHash-2-4
  authentication and `v2_fwd_rb` zero-drop cold-ARP fallback.
- **Sandboxed swarm actuator, KVMesh (`"SYNK"`), and MCP JSON-RPC 2.0 bridge**:
  kernel-enforced `os.Root` filesystem sandbox, 16-bucket hierarchical anti-entropy,
  Lamport GC watermarks with snapshot replacement, quorum lease locks with monotonic
  fencing tokens, multi-KB chunked file and live 2,928-byte model sync, and 14 MCP tools
  over stdio (read-only by default; `--allow-mutations` / `--tools` opt-in).
- **Cross-OS portability & release pipeline**: 5-target static builds (`linux/amd64`,
  `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`) with static CO-RE ELF
  verification on all platforms, `version` command, `--auth-key-file` / `SYN4PS3_AUTH_KEY`
  secret loading, fuzz targets, and tag-triggered release automation.

### Security

- Domain-separated SipHash-2-4 MACs across `"SYN5"` control, full replies, Hop-1/Hop-2
  forwarded frames, `"SWR1"` results, and `"SYNK"` peer frames, with 64-entry
  `bpf_spin_lock` sliding replay windows and zero-key rejection.
- Hardened XDP packet validation (VLAN tagging, IPv4 options/fragments/length/unicast
  checks, `int64`-clamped fixed-point bias math, and Hop-1 tail scrubbing).
- Enforced `os.Root` filesystem confinement, bounded memory caps across UDP server,
  KVMesh, and MCP framing, structured MCP audit logging, and refusal to start with the
  development key unless `--insecure-dev-key` is explicitly supplied.
