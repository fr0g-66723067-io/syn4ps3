# Changelog

All notable changes to syn4ps3 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
signed annotated tags (`vX.Y.Z`).

## [Unreleased]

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
