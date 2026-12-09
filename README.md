# syn4ps3

CPU-only Linux 7.0 eBPF CO-RE XDP + Go neural inference engine, hot-pluggable kernel module fabric, and machine-speed binary swarm actuator. Executes quantized fixed-point MLPs directly inside XDP hooks over IPv4 UDP (`float_ops=0`), bridges LLMs to edge nodes via 14 MCP JSON-RPC 2.0 tools over 64-byte `int8` latent vectors, forwards quantized tensors node-to-node inside XDP across L2 and strict `rp_filter=1` routed L3 networks (`bpf_fib_lookup` + zero-drop cold-ARP fallback), and synchronizes distributed KV state, quorum lease locks, and multi-KB binary blobs/models across a self-healing binary peer mesh (`"SYNK"`).

## Documentation

| Guide | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System topology diagram, v1/v2/plugin internals, all 14 verified CO-RE eBPF programs, full BPF map inventory, cryptographic trust boundaries, bounded-memory GC |
| [docs/PROTOCOLS.md](docs/PROTOCOLS.md) | Byte-accurate wire layouts for `"SYN4"` (29B), `"SYN5"` (272B, 12 opcodes), `"SWR1"` (264B signed `SwarmResult`), `"SYNK"` (11 peer mesh opcodes), SipHash-2-4 MAC constructions, and all 4 kernel ring buffers |
| [docs/CLI_AND_MCP.md](docs/CLI_AND_MCP.md) | All 27 CLI subcommands & flags, all 14 MCP JSON-RPC 2.0 tools with schemas & examples, 4 dynamic eBPF plugin parameter tables, `Makefile` test matrix, measured Linux 7.0 benchmarks |
| [docs/USE_CASES.md](docs/USE_CASES.md) | 44 concrete and creative use-cases across 10 domains (LLM-to-swarm control, edge defense, distributed consensus, split-layer AI, robotics/IoT, HFT risk gates, storage triage, 5G/MEC, cyber ranges, frontier apps), capability matrix, and honest architectural boundaries |

## Key Capabilities

- **v1 Compact XDP Engine ([bpf/xdp_nn.c](bpf/xdp_nn.c), UDP `:9999`, `"SYN4"` 29B)**: 2-layer fixed-point ReLU MLP (`16 -> 8 -> 4`, 160 MACs), atomic double-buffered hot-swap, composite `(src_ip, src_port)` RFC 1982 hybrid dedup/replay, 2-node chained `bpf_redirect` inference, 256 KiB `events_rb` telemetry, and SmartNIC `xdp_nn_offload_prog` (`netdevsim` verified).
- **v2 Scalable 4-Stage Tail-Call ML Engine ([bpf/xdp_v2.c](bpf/xdp_v2.c), UDP `:9998`, `"SYN5"` 272B)**: 3-layer residual quantized-GELU MLP (`64 -> 32 -> 16 -> 8`, 2,688 MACs; up to 4× batched = 10,752 MACs/pkt at `74k–90k infer/s`, `p50=38–47 µs`), 8 concurrent double-buffered models, pure-integer Softmax confidence LUT, live per-flow autonomous inline `XDP_DROP` defense, and closed-loop `v2-adapt`.
- **Dynamic Hot-Pluggable eBPF Kernel Modules ([bpf/xdp_plugins.c](bpf/xdp_plugins.c))**: 8 runtime slots (`v2_plugins[0..7]`) loading 4 independently verified CO-RE modules (`mod_entropy_probe`, `mod_xor_cipher`, dual-signature `mod_pattern_guard`, `mod_latency_beacon`) via `MapReplacements` with zero XDP detach, live Q8 EWMA telemetry, and autonomous in-kernel `conf_threshold` tightening.
- **Zero-Copy XDP-to-XDP Forwarding & Cold-ARP Fallback (`OP_SWARM_FORWARD = 0x0C`)**: Source-IP-honest 2-node triangular forwarding across L2 bridges (`69–87 µs` median, 8–13× faster than userspace relay) and strict `rp_filter=1` routed 3-subnet L3 networks (`93 µs` median) via Linux 7.0 `bpf_fib_lookup()`, backed by `v2_fwd_rb` zero-drop cold-ARP fallback (`retries=0`).
- **Self-Healing Binary Peer Mesh & MCP Bridge (`"SYNK"` UDP `:9997`, `mcp-serve`)**: End-to-end SipHash-2-4 authenticated control/return/peer frames, 16-bucket hierarchical anti-entropy (verified under 30% `tc netem` loss), replicated Lamport GC watermarks + clean snapshot replacement (zero tombstone resurrection), quorum lease locks with monotonic fencing tokens, multi-KB chunked file & live 2,928-byte model hot-swap sync, bounded-memory GC sweepers, and 14 MCP tools over stdio.

## Quick Start

```bash
make build          # dump bpf/vmlinux.h, compile CO-RE eBPF objects, build bin/syn4ps3
make verify         # Clang Static Analyzer + UBSan/ASan + Linux kernel verifier audit (14 progs)
make test           # unprivileged Go -race unit suite
make test-bpf       # privileged kernel BPF_PROG_TEST_RUN suite
make test-v2        # 2-netns native XDPDriverMode v2 inline-defense + throughput suite
make test-swarm     # 3-netns native XDPDriverMode 14-tool MCP + cold-ARP + 30% loss chaos + blob sync
make test-swarm-l3  # 4-netns 3-subnet strict rp_filter=1 L3 routed bpf_fib_lookup + SYNK suite
make test-all       # full verification, unit, BPF, E2E, and benchmark pipeline
```
