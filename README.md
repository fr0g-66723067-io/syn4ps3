# syn4ps3

CPU-only Linux eBPF CO-RE XDP + Go neural inference engine running quantized fixed-point MLPs directly inside XDP hooks over IPv4 UDP — spanning both a compact 2-layer v1 engine (`16 -> 8 -> 4`, port `:9999`) and a scalable 4-stage tail-called v2 engine (`64 -> 32 -> 16 -> 8`, 2,688 MACs, up to 4× batched = 10,752 MACs/pkt, port `:9998`).

## Architecture

### v1 Engine ([bpf/xdp_nn.c](bpf/xdp_nn.c), [bpf/nn_core.h](bpf/nn_core.h), UDP `:9999`, `"SYN4"` 29B)
- **2-layer fixed-point MLP (`16 -> 8 -> 4`, 160 MACs)** with zero float ops, `BPF_MAP_TYPE_ARRAY` double-buffered atomic hot-swap (`model_map` + `active_map`), composite `(src_ip, src_port)` hybrid deduplication with RFC 1982 wraparound, and lock-free `BPF_MAP_TYPE_RINGBUF` telemetry (`events_rb`).
- **Chained two-node inference**: Node A executes Layer 1 and `bpf_redirect`s to Node B; Node B executes Layer 2 and returns via `XDP_TX`; Node A redirects the reply directly back to the client.
- **Hardware offload program (`xdp_nn_offload_prog`)**: dedicated SmartNIC-offloadable XDP MLP (`map_ifindex` + `prog_ifindex` + `XDP_FLAGS_HW_MODE`), verified on Linux `netdevsim`.

### v2 Scalable ML Engine ([bpf/xdp_v2.c](bpf/xdp_v2.c), [bpf/v2_core.h](bpf/v2_core.h), UDP `:9998`, `"SYN5"` 272B)
- **Tail-called 3-layer residual GELU MLP (`64 -> 32 -> 16 -> 8`, 2,688 MACs — 17× larger)**:
  - Split across 4 tail-called stages (`BPF_MAP_TYPE_PROG_ARRAY`: `xdp_v2_entry` → `xdp_v2_layer1` → `xdp_v2_layer2` → `xdp_v2_layer3`) using a per-CPU scratchpad (`v2_scratch_map`) and `bpf_loop()` so loop bodies are verified once regardless of layer width.
  - Pooled residual skip connection (`32 -> 16`), 256-entry quantized **GELU LUT** (`v2_lut_map`), and 256-entry **exp LUT** computing pure-integer Softmax confidence (`0..255`).
- **Multi-opcode command plane & multi-model routing (`model_id = 0..7`, 16 double-buffered slots)**:
  - `OP_INFER` (`0x01`): single 64-feature inference returning 8 logits + `pred_class` + Softmax confidence.
  - `OP_BATCH_INFER` (`0x02`): up to 4 × 64-byte vectors in a single UDP packet (**10,752 MACs across 12 tail calls** in one `XDP_TX` round-trip).
  - `OP_POLICY_ENFORCE` (`0x03`): ML-driven XDP verdict — drops matching predicted classes (`policy_mask`) directly via `XDP_DROP`.
  - `OP_FLOW_INFER` (`0x04`): extracts live 64-feature temporal windows (EWMA IAT, packet sizes, port transitions, 16-packet rolling history) tracked from passing L3/L4 traffic in `v2_flow_map` and classifies real flows inside XDP.
  - `OP_PING` (`0x05`) & `OP_STATS` (`0x06`): in-band kernel timestamp & counter queries answered directly via `XDP_TX`.
  - **SipHash-2-4 cryptographically authenticated control opcodes** (128-bit secret key + 64-bit keyed MAC + monotonic `update_seq` replay guard):
    - `OP_WEIGHT_DELTA` (`0x07`): copies active model to inactive slot via `bpf_loop`, applies signed Layer-3 weight/bias deltas, and flips `active_slot` atomically in XDP.
    - `OP_POLICY_SET` (`0x08`): dynamically toggles autonomous inline defense (`inline_enforce`), re-classification stride (`eval_stride`), confidence threshold (`conf_threshold`), `policy_mask`, and `inline_model_id` in-band.
    - `OP_FLOW_RESET` (`0x09`): deletes a target IP's flow entry from `v2_flow_map` to unblock a dropped flow live on the wire.
- **Autonomous inline live-flow defense & closed-loop adaptation**:
  - When `inline_enforce` is active, passing background traffic is periodically tail-called through the flow-calibrated 3-layer MLP (`v2-train-flow` → `testdata/v2_flow_model.json`), autonomously `XDP_DROP`ping malicious flows (e.g. live port-scan bursts) while passing benign traffic (`v2-flows` inspects live verdicts).
  - `v2-adapt` closes the loop: watches `v2_events_rb` asynchronously and pushes SipHash-2-4 authenticated `OP_WEIGHT_DELTA` frames back to XDP upon alert triggers.

- **LLM-to-Swarm Machine-Speed Latent Intent Bridge, Zero-Copy XDP Mesh, Autonomous Adaptation & Self-Healing SYNK (`OP_SWARM_INTENT = 0x0A`, `OP_PLUGIN_EXEC = 0x0B`, `OP_SWARM_FORWARD = 0x0C`)**:
  - **End-to-end SipHash-2-4 authentication**: full-frame 256-byte SipHash-2-4 request MACs inside XDP, 32-byte SipHash-2-4 signed XDP_TX reply ACKs (`OP_SWARM_INTENT`, `OP_PLUGIN_EXEC`, `OP_SWARM_FORWARD`), and SipHash-2-4 signed 264-byte `SwarmResult` datagrams with per-node replay tracking.
  - **Zero-Copy XDP-to-XDP 2-Node Neural Forwarding (`OP_SWARM_FORWARD`, `v2_peer_map`, Linux 7.0 `bpf_fib_lookup`)**: Node 1 executes its 3-layer MLP in XDP, packs its 64-D quantized neural representation (`h1 || h2 || out || meta`), resolves live L2 or cross-subnet L3 gateway next-hop MACs via `bpf_fib_lookup()`, and emits `XDP_TX` to Node 2's XDP hook—where Node 2 runs its 3-layer MLP, resolves its return path via `bpf_fib_lookup()`, and replies via signed `XDP_TX` straight to the coordinator across same-L2 or multi-subnet routed L3 hops with zero userspace crossings.
  - **Dynamic BPF Tail-Call Kernel Modules & Autonomous Adaptation ([bpf/xdp_plugins.c](bpf/xdp_plugins.c))**: nodes hot-plug 4 independently verified CO-RE eBPF modules (`mod_entropy_probe`, `mod_xor_cipher`, dual-signature `mod_pattern_guard`, `mod_latency_beacon`) into `v2_plugins[0..7]` via `MapReplacements` sharing both `v2_plugin_cfg_map` and `v2_ctrl_map`. Plugins maintain Q8 EWMA telemetry and autonomously tighten `conf_threshold` directly in kernel space when `anomaly_hits >= adapt_thresh`, while `swarm-node --auto-adapt` runs unattended lock-coordinated atomic double-buffered online micro-updates.
  - **Self-Healing Hierarchical Binary KV, Quorum Locking & Multi-KB Blob/Model Sync (`"SYNK"`, UDP `:9997`)**: SipHash-2-4 authenticated LWW KV replication with 16-bucket hierarchical anti-entropy digests (repairing only divergent buckets, verified under 30% `tc netem` loss), quorum lease locks with strictly monotonic fencing tokens, SHA-256-verified chunked multi-KB binary transfers (files + live 2,928-byte `v2_model` atomic hot-swaps), and bounded-memory GC sweepers across blob assemblies, tombstones, locks, history keys, and O(1) sliding coordinator replay windows.
  - `mcp-serve` exposes 14 MCP JSON-RPC 2.0 tools over stdio (`swarm_ping`, `swarm_dispatch_latent`, `swarm_fs_op`, `swarm_sys_metrics`, `swarm_kv`, `swarm_latent_relay`, `swarm_plugin_load`, `swarm_plugin_unload`, `swarm_plugin_exec`, `swarm_lock`, `swarm_plugin_telemetry`, `swarm_adapt`, `swarm_kernel_forward`, `swarm_blob_sync`).

## Build, Verify, Test & Benchmark

```bash
make build         # generate bpf/vmlinux.h + bpf2go CO-RE objects + bin/syn4ps3
make train         # train & quantize v1 4-class telemetry MLP
make v2-train      # train & quantize v2 8-class, flow-calibrated, and swarm latent-router MLPs
make verify        # Clang Static Analyzer + UBSan/ASan (v1 + v2) + kernel verifier audit (14 progs)
make test          # unprivileged Go unit tests (-race)
make test-bpf      # privileged kernel BPF_PROG_TEST_RUN suite (v1 + v2 tail-call + swarm intent)
make test-e2e      # sudo ./scripts/test_netns.sh (v1 driver-mode E2E + ringbuf watch)
make test-chain    # sudo ./scripts/test_chain.sh (v1 3-netns two-node chained XDP E2E)
make test-offload  # sudo ./scripts/test_offload.sh (NIC probe + netdevsim xdpoffload test)
make test-v2       # sudo ./scripts/test_v2_netns.sh (v2 tail-call, SipHash, inline defense, v2-adapt)
make test-swarm    # sudo ./scripts/test_swarm.sh (3-netns MCP LLM bridge + 2-node XDP swarm E2E)
make bench-e2e     # sudo ./scripts/bench_netns.sh (v1 XDP driver/generic +/- ringbuf vs userspace UDP)
make test-all      # run the complete suite end to end
```
