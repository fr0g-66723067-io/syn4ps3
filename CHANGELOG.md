# Changelog

All notable changes to syn4ps3 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
signed annotated tags (`vX.Y.Z`).

## [Unreleased]

### Added

- **Observability Pack (`deploy/observability/`)**: Ready-to-import Grafana dashboard JSON
  (`syn4ps3-grafana-dashboard.json`, `uid: syn4ps3-xdp-v2`) and Prometheus alerting rules
  (`syn4ps3-alerts.yml`) covering `auth_fail` spikes, ringbuf drops, inline `XDP_DROP` surges,
  datapath errors, and autonomous plugin adaptation triggers.
- **IPv6 v2 XDP & dual-stack UDP data plane (`bpf/xdp_v2.c`, `internal/client/v2.go`, `internal/server/v2_udp.go`)**:
  Added `ETH_P_IPV6` (`0x86DD`) handling in `xdp_v2_entry` and `xdp_v2_layer3` for `"SYN5"`
  inference/batch/policy/flow/ping/stats with mandatory RFC 8200 IPv6 UDP checksums
  (`v2_swap_and_csum_v6`) and live IPv6 flow tracking (`v2_track_live_flow_v6`), plus dual-stack
  IPv4/IPv6 UDP support in `V2Client` and `V2UDPServer` (`TestXDPV2IPv6InferBatchPolicyAndFlow`,
  `TestV2UDPServerIPv6Loopback`).
- **Live `linux/arm64` QEMU kernel verification (`scripts/verify_arm64_qemu.sh`, `make verify-arm64`)**:
  Boots an official Ubuntu 24.04 `linux/arm64` BTF-enabled kernel (`6.8.0-147-generic`) under
  `qemu-system-aarch64` to verify all 14 CO-RE eBPF programs and all 9 `BPF_PROG_TEST_RUN` tests
  natively on `aarch64`.

### Fixed

- **Linux `<= 6.8` eBPF verifier compatibility (`bpf/xdp_v2.c`)**: Re-parse packet pointers
  on the `OP_PLUGIN_EXEC` `bpf_tail_call` empty-slot fallthrough path so Linux `5.17`–`6.8`
  eBPF verifiers (caught during live `linux/arm64` 6.8 kernel testing) accept `xdp_v2_entry`
  cleanly alongside Linux `7.0`.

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
- **Key generation CLI (`syn4ps3 keygen`)**: generates cryptographically random non-zero
  128-bit SipHash-2-4 keys atomically into `0600` files (`--out`, refusing overwrite without
  `--force`) or `--stdout`.
- **Prometheus / OpenMetrics exporter (`internal/metrics/prometheus.go`, `--metrics-listen`)**:
  Zero-dependency `/metrics` (`0.0.4`) and `/healthz` HTTP server wired into `v2-serve`,
  `v2-serve-udp`, and `swarm-node`, exporting all v2 datapath counters and per-slot dynamic
  eBPF plugin telemetry (`active`, `hits`, `anomaly_hits`, `ewma_score`, `adapt_events`).
- **Hardened `systemd` deployment templates (`deploy/systemd/`) & Example 03 live XDP runner**:
  Least-privilege `CAP_BPF` + `CAP_NET_ADMIN` service units (`syn4ps3-v2.service`,
  `syn4ps3-swarm.service`) and `examples/03-mcp-edge-swarm/run_live_xdp.sh` verifying all 6
  live MCP swarm tools plus `/metrics` scraping against 2 native `XDPDriverMode` nodes.
- **PyTorch Quantization-Aware Training helper (`tools/qat_v2.py`) & Example 04 (`examples/04-pcap-to-xdp-defense/`)**:
  Straight-Through Estimator (STE) symmetric `int8` QAT module (`Syn4ps3V2QATMLP`) matching
  `bpf/v2_core.h` plus a full runnable PCAPNG -> `v2-extract-pcap` -> QAT -> `v2-quantize`
  -> `v2-serve-udp --metrics-listen` -> Go SDK scoring + `/metrics` example.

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
