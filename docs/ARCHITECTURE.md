# syn4ps3 Architecture

`syn4ps3` is a CPU-only Linux eBPF CO-RE and Go neural inference engine. It runs quantized fixed-point multi-layer perceptrons (`float_ops=0`) directly inside Linux XDP hooks over IPv4/IPv6 UDP and inside system-wide tracepoint/`fentry`/BPF LSM hooks (minimum Linux `5.8+` for v1 and `sys` tracepoints, `5.17+` for v2 and plugins, `5.7+` for BPF LSM; verified on Linux `7.0` x86_64 and Linux `6.8` arm64).

Around those two in-kernel inference paths, `syn4ps3` provides dynamic hot-pluggable eBPF modules, zero-copy XDP-to-XDP forwarding across L2 and strict `rp_filter=1` L3 networks, a self-healing binary peer mesh (`"SYNK"`), and a 20-tool MCP JSON-RPC 2.0 bridge (`mcp-serve`) for AI agents and controllers.

## System Topology

```mermaid
flowchart LR
    LLM["LLM / Agent Client"] <-->|"MCP JSON-RPC 2.0 (stdio, 20 tools)"| MCP["syn4ps3 mcp-serve / Coordinator"]
    MCP -->|"UDP :9998 SYN5 (272B, 256B SipHash-2-4)"| N1XDP["Node 1 XDP (xdp_v2_entry -> L1 -> L2 -> L3)"]
    N1XDP -->|"XDP_TX signed ACK (32B SipHash)"| MCP
    N1XDP -->|"OP_PLUGIN_EXEC tail-call"| N1PLUG["v2_plugins[0..7] (4 CO-RE modules)"]
    N1XDP -->|"OP_SWARM_FORWARD (bpf_fib_lookup L2/L3)"| N2XDP["Node 2 XDP (L1 -> L2 -> L3)"]
    N2XDP -->|"Direct signed XDP_TX reply (rp_filter=1 safe)"| MCP
    N1XDP -->|"v2_swarm_rb (216B) / v2_fwd_rb (280B)"| N1ACT["Node 1 swarm-node (Sandboxed FS / KV / Adapt / ARP Fallback)"]
    N2XDP -->|"v2_swarm_rb (216B) / v2_fwd_rb (280B)"| N2ACT["Node 2 swarm-node (Sandboxed FS / KV / Adapt / ARP Fallback)"]
    N1ACT <-->|"UDP :9997 SYNK (Signed LWW KV, 16-Bucket Anti-Entropy, Locks, Blobs + sys_model)"| N2ACT
    N1ACT -->|"Signed 264B SWR1 SwarmResult (UDP)"| MCP
    N2ACT -->|"Signed 264B SWR1 SwarmResult (UDP)"| MCP
    MCP <-->|"MCP JSON-RPC 2.0 (sys_stats/sys_procs/sys_policy_set/sys_allowlist/sys_quarantine/sys_cg_policy)"| SYSS["sys-serve (tracepoints + fentry/commit_creds + optional BPF LSM)"]
    KERN["Host processes / creds / signals / mm / BPF / sockets"] -->|"monotonic-counter 64-D features"| SYSS
    SYSS -->|"sys_model_map (4 slots, sys_cg_policy_map routing) 3-layer MLP -> alert/audit"| KERN
    SYSS -->|"sys_events_rb / sys_samples_rb"| SYSACT["sys-watch / sys-record / sys-procs / sys-policy / sys-quarantine / sys-cg-policy"]
    SYSACT -->|"OCSF v1.1.0 (class_uid 2004) / Elastic ECS 8.11 + /proc lineage + workload meta"| SIEM["SIEM / Elastic / LLM"]
    SYSS -->|"high-confidence alert peer quarantine (--xdp-pin-dir, TTL)"| N1XDP
    N1XDP -->|"XDP-dropped peers -> sys_suspect_peer_map (1s sync)"| SYSS
    N1ACT -->|"SYNK sys_model chunks (2,928B)"| SYSS
```

## Subsystems

### 1. v1 Compact XDP Engine (`bpf/xdp_nn.c`, `bpf/nn_core.h`, UDP `:9999`)
- **Topology**: 2-layer fixed-point ReLU MLP (`16 -> 8 -> 4`, 160 MACs, `int8` weights/inputs, `int32` biases/accumulators, bit-shift quantization `shift1`/`shift2`).
- **Atomic Double-Buffering**: `model_map` holds 2 slots (`0` and `1`); `swap` writes the inactive slot then flips `active_map[0].slot` in a single atomic map update—eliminating torn reads during live traffic.
- **Hybrid Deduplication**: `dedup_map` is keyed by composite `(src_ip, src_port)` with RFC 1982 serial-number wraparound: stale sequences are dropped (`XDP_DROP`), exact duplicates replay the cached 4-byte output (`XDP_TX`), and fresh sequences run inference.
- **Chained 2-Node Inference**: `xdp_stage1_in_prog` runs Layer 1 (`16 -> 8`) on Node A and `bpf_redirect`s to Node B (`xdp_stage2_prog`), which runs Layer 2 (`8 -> 4`) and returns via `XDP_TX` to Node A (`xdp_stage1_out_prog`), which redirects back to the client.
- **SmartNIC Hardware Offload**: `xdp_nn_offload_prog` uses a single-entry `offload_model_map` (`map_ifindex` + `prog_ifindex` + `XDP_FLAGS_HW_MODE`), live-verified on Linux `netdevsim`.
- **Telemetry**: 256 KiB lock-free `events_rb` (`BPF_MAP_TYPE_RINGBUF`) streams 32-byte `syn_event` records asynchronously (`watch`).

### 2. v2 Scalable Tail-Call ML Engine (`bpf/xdp_v2.c`, `bpf/v2_core.h`, UDP `:9998`)
- **Topology**: 3-layer residual quantized-GELU MLP (`64 -> 32 -> 16 -> 8`, **2,688 MACs per inference**; up to 4× batched = **10,752 MACs per UDP packet** across 12 tail calls):
  - **Stage 0 (`xdp_v2_entry`)**: parses Ethernet/IPv4/UDP, tracks live non-SYN5 passing flows in `v2_flow_map`, drives autonomous inline defense, authenticates control opcodes via full-frame 256-byte SipHash-2-4, dispatches dynamic plugins (`v2_plugins`), or stages 64-D inputs into per-CPU `v2_scratch_map` and tail-calls `V2_STAGE_L1`.
  - **Stage 1 (`xdp_v2_layer1`)**: computes 32 hidden neurons via `bpf_loop(32, v2_l1_neuron_cb, ...)` using the 256-entry quantized GELU LUT (`v2_lut_map`), then tail-calls `V2_STAGE_L2`.
  - **Stage 2 (`xdp_v2_layer2`)**: computes 16 hidden neurons via `bpf_loop(16, v2_l2_neuron_cb, ...)` with a pooled residual skip connection (`h2[j] += (h1[2j] + h1[2j+1]) >> 1` when `V2_MFLAG_RESIDUAL` is set), then tail-calls `V2_STAGE_L3`.
  - **Stage 3 (`xdp_v2_layer3`)**: computes 8 output logits + argmax + pure-integer Softmax confidence (`0..255`) using the 256-entry `exp_lut` (`exp(-delta/16) * 1024`), loops back to `V2_STAGE_L1` for remaining batch items, or executes the terminal action (`XDP_TX` inference reply, `XDP_DROP` policy enforcement, `v2_swarm_rb` dispatch, or `OP_SWARM_FORWARD` L2/L3 kernel forwarding).
- **Multi-Model Hosting**: 8 concurrent models (`model_id = 0..7`) × 2 double-buffered slots = 16 `v2_model` entries (2,928 bytes each) in `v2_model_map`, each governed by `v2_ctrl_map[model_id]`.
- **Live Per-Flow Temporal Extraction & Autonomous Inline Defense (IPv4 & IPv6)**: `v2_track_live_flow` (IPv4) and `v2_track_live_flow_v6` (IPv6 `ETH_P_IPV6`, 20-byte collision-free `v2_flow_key`) maintain `v2_flow_tcp_logiat_v1` features per source IP in `v2_flow_map` (16,384 LRU entries): EWMA packet length/IAT, TCP/UDP/ICMP/ICMPv6 counts, destination port transitions, `f8..f15` TCP `SYN`/`RST`/`FIN`/`PSH` ratios, small-packet (`<=80 B`) ratio, coarse Q4 `ilog2` EWMA IAT (`1 µs..32 s`), `ilog2` IAT bimodality, `SYN - PSH` excess, and 16-packet rolling length/IAT windows. Windowed behavioral counters halve every 60s (`V2_FLOW_DECAY_NS`). IPv6 `"SYN5"` frames (`OP_PING`, `OP_STATS`, `OP_INFER`, `OP_BATCH_INFER`, `OP_POLICY_ENFORCE`, `OP_FLOW_INFER`) are answered via `XDP_TX` with mandatory RFC 8200 IPv6 UDP checksums (`v2_swap_and_csum_v6`). When `inline_enforce=1`, active `V2_VERDICT_DROP` peers take the O(1) drop fast path for a 60s TTL (`V2_VERDICT_TTL_NS`, resetting windowed counters/history cleanly on probation expiry), while `ALLOW` flows re-run the 3-layer MLP (`V2_OP_INLINE_AUTO`) every `eval_stride` packets. See `docs/AI_ATTACKER_MODEL.md` for the bundled port-invariant (`f7`-masked) `testdata/v2_ai_attacker_model.json`.

### 3. Dynamic Hot-Pluggable Kernel Modules (`bpf/xdp_plugins.c`, `internal/bpf/plugins.go`)
- 8 runtime-programmable slots (`v2_plugins[0..7]`, `BPF_MAP_TYPE_PROG_ARRAY`) paired with `v2_plugin_cfg_map`.
- `V2Runner.LoadPluginWithAdapt` loads individual `SEC("xdp")` modules from the embedded CO-RE ELF (`xdpplug_bpfel.o`) via `cilium/ebpf` `CollectionOptions.MapReplacements`, binding the newly loaded program directly to the live node's `v2_plugin_cfg_map` and `v2_ctrl_map` with **zero XDP detach or packet-processing interruption**.
- **Built-in kernel modules**:
  1. `mod_entropy_probe`: computes printable/high-bit/zero byte histograms, byte-to-byte transition rate, and integer entropy score (`0..255`); flags high-entropy (encrypted/compressed) payloads.
  2. `mod_xor_cipher`: wire-speed keyed XOR stream transform (`param0`) + 64-bit FNV-1a digest over up to 176 bytes in-place.
  3. `mod_pattern_guard`: dual-signature 4-byte wire-speed DPI scanner (`param0` = primary signature e.g. `\x7fELF`, `param2` = secondary signature e.g. `MZ\x90\x00`, `param1 != 0` enables immediate `XDP_DROP`) using two linear single-byte shift-register `bpf_loop` passes.
  4. `mod_latency_beacon`: returns kernel monotonic timestamp (`bpf_ktime_get_ns`), executing CPU ID (`bpf_get_smp_processor_id`), `ingress_ifindex`, and cumulative hit count.
- **Autonomous In-Kernel Adaptation**: every plugin updates `hits`, `last_score`, Q8 fixed-point `ewma_score`, and `anomaly_hits` in `v2_plugin_cfg_map`. When `adapt_thresh > 0` and `anomaly_hits` crosses a multiple of `adapt_thresh`, the plugin **directly increments `v2_ctrl_map[0].conf_threshold`** (by `adapt_step`, capped at `220`) inside the packet path and sets bit 7 (`0x80`) on the signed reply (`adapt_triggered=true`).

### 4. Zero-Copy XDP-to-XDP Forwarding & Cold-ARP Zero-Drop Fallback
- **`OP_SWARM_FORWARD` (`0x0C`)**:
  - **Hop 1 (Node 1)**: runs Node 1's 3-layer MLP, packs its 64-D quantized neural representation (`h1[32] || h2[16] || out[8] || meta[8]`) into `body[0..63]`, stores `(orig_coord_ip, orig_coord_port)` in `body[77..82]` (`V2_FWD_COORD_MARKER = 0x55`) and original MAC in `body[64..69]`, rewrites `ip->saddr` to Node 1's own legitimate egress-subnet IP (passing **strict `rp_filter=1`** on any L3 router), and queries Linux 7.0 `bpf_fib_lookup()` for the live L2/L3 next-hop MAC.
  - **Hop 2 (Node 2)**: runs Node 2's 3-layer MLP on Node 1's 64-D tensor, signs the reply (`body[24..31]`) carrying both Hop-1 and Hop-2 outputs, queries `bpf_fib_lookup()` for the return route to `orig_coord_ip`, and returns `XDP_TX` directly from Node 2's legitimate IP to the coordinator.
  - **Zero-Drop Cold-ARP Fallback (`v2_fwd_rb`)**: if `bpf_fib_lookup()` returns `BPF_FIB_LKUP_RET_NO_NEIGH` (cold local ARP entry, packet #1 only) and no static fallback MAC is set, XDP copies the full 272-byte frame + target IPv4:port into the 256 KiB `v2_fwd_rb` ring buffer. `Worker.runFwdFallbackLoop` immediately transmits it via a normal Linux UDP socket—delivering packet #1 with zero drop while forcing the Linux kernel to emit ARP `who-has` and populate the neighbor table so packet #2 onward hits `BPF_FIB_LKUP_RET_SUCCESS` at wire speed.

### 5. Sandboxed Swarm Actuators, Autonomous Controller & Binary `SYNK` Peer Mesh
- **Sandboxed Actuator (`internal/swarm/worker.go`)**: consumes 216-byte `v2_swarm_rb` events decoded by the 3-layer latent-intent router (`testdata/v2_swarm_model.json`), enforces kernel-level `os.Root` (`openat2`) confinement under `--root` (blocking symlinks escaping root, absolute paths, non-regular files, and `../` traversal with `SwarmStatusSandbox`, with 64 KiB read and 64 MiB disk quota caps), executes FS/KV/lock/`/proc`/plugin/adapt/blob primitives on a bounded 4-worker pool, and returns a SipHash-2-4 signed 264-byte binary `SwarmResult` (`"SWR1"`).
- **Unattended `--auto-adapt`**: background loop in `Worker.Run` polls `v2_plugin_cfg_map` every 100 ms; when cumulative plugin anomalies advance, it acquires distributed lock `"adapt-model-0"`, applies a bounded atomic double-buffered online micro-update (`V2Runner.ApplyMicroUpdate`), replicates `adapt:last:<nodeID>` into the binary KV mesh, and releases the lock.
- **Self-Healing Binary Peer Mesh (`internal/swarm/kv_mesh.go`, UDP `:9997`, `"SYNK"`)**:
  - **LWW Replicated KV**: SipHash-2-4 authenticated `Put`/`Del` with deterministic `(LamportTS, OriginID)` conflict resolution.
  - **16-Bucket Hierarchical Anti-Entropy**: 100 ms gossip sends a 64-bit root digest + 16 × 32-bit FNV-1a bucket digests; peers compute a 16-bit `diffMask` and repair only divergent buckets (live-verified under 30% `tc netem` packet loss).
  - **Lamport GC Watermark Fencing**: sweeping expired tombstones advances `gcWatermark` (embedded in every digest). Incoming writes with `ts <= gcWatermark` are rejected (`StaleRejected`), and lagging reconnecting peers (`lamport < remoteWatermark`) purge pre-watermark entries (`WatermarkResets`) and pull a clean `KVSyncOpFullSnapshot`—preventing tombstone resurrection after arbitrary-length partitions.
  - **Quorum Lease Locking**: majority-quorum (`N/2 + 1`, unanimous for 2 nodes) mutual exclusion with strictly monotonic fencing tokens and automatic TTL expiry.
  - **Multi-KB Chunked Binary Blob & Live Model Sync**: streams up to 64 KiB in 162-byte SipHash-signed chunks with SHA-256 verification and automatic retries, supporting sandboxed file sync (`blobs/<name>`), live 2,928-byte `v2_model` atomic hot-swaps (`HotSwapModelRaw`), and distributed host-event models via `BlobKindSysModel = 2` (`kind="sys_model"`, reloaded into a pinned `sys_model_map` slot on peers).
  - **Bounded-Memory GC**: `maintenanceLoop` sweeps completed blob assemblies (`60s` TTL), abandoned partial assemblies (`15s` TTL, hard cap `256`), expired locks, tombstones (`5m` TTL), `adapt:hist:*` records (`10m` TTL), and stale rate-limit entries; `Coordinator` uses a fixed 40-byte-per-node 256-bit sliding `replayWindow`.

### 6. BYO-Dataset Pipeline, External Quantization & Cross-OS Public Go SDK
- **Dataset & Feature Normalization (`internal/nn/dataset.go`)**: Parses bounded (64 MiB max) CSV, JSON array, and JSONL/NDJSON labeled datasets for v1 (16 features, 4 classes) and v2 (64 features, 8 classes), supports explicit or inferred string class mappings, fits serializable `Scaler` transforms (`auto`, `none`, `maxabs`, `minmax`, `zscore`) to `[-127, 127]` `int8`, and performs deterministic stratified train/test splits.
- **External Float-to-XDP Quantizer (`internal/nn/quantize.go`, `tools/export_weights.py`)**: Converts externally trained float64 MLP weights (`FloatV1Weights` / `FloatV2Weights`, exported from PyTorch `.pt`/`.pth`, NumPy `.npz`, or JSON) into bit-exact XDP `int8`/`int32` models (supporting both v2 GELU+Residual and ReLU-only modes) with calibration parity reporting (`float_accuracy`, `quant_accuracy`, `top1_agreement`, `max_abs_logit_err`) and analytical fallback when calibration data is omitted.
- **Importable Go SDK (`pkg/syn4ps3`)**: Exposes a pure-Go (`CGO_ENABLED=0`), 5-target cross-OS (`linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/amd64`) public facade over `"SYN4"`/`"SYN5"`/`"SWR1"`/`"SYNK"` wire framing, SipHash-2-4 key/MAC utilities, `V1Client`/`V2Client` and high-level v2 helpers (`InferV2`, `BatchInferV2`, `PingV2`, `StatsV2`, `FlowInferV2`), `ListenV1UDP`, multi-node swarm `Coordinator`, dataset/scaler loaders, trainers, and quantizers while keeping Linux eBPF loader internals private under `internal/bpf`. `pkg/syn4ps3` keeps **zero third-party dependencies** and `internal/swarm` stays decoupled from `internal/bpf`, both enforced in `make release-gate`.

### 7. Host/Kernel-Event Neural Engine (`bpf/sys_v2.c`, `bpf/sys_core.h`, `internal/bpf/sys_loader.go`)

- **Hooks & 64-D Behavioral Model (24 CO-RE programs)**:
  - **15 Tier-1 hooks**: 14 tracepoints (`fork`, `exec`, `exit`, `signal`, `mprotect`, `memfd_create`, `ptrace`, `unshare`, `bpf`, `userfaultfd`, `setns`, `io_uring_setup`, `io_uring_submit_req`, `process_vm_writev`) plus `fentry/commit_creds` (`sys_tp_io_uring_submit` is best-effort optional when `CONFIG_IO_URING` is absent).
  - **9 Tier-2 optional BPF LSM hooks** (`sys_lsm_*`, disabled with `--no-lsm` on kernels without `CONFIG_BPF_LSM`): synchronous gating on `bprm_check_security`, `file_open`, `file_mprotect`, `mmap_file`, `task_fix_setuid`, `ptrace_access_check`, `socket_connect` (IPv4 & IPv6), `bpf`, and `kernel_module_request`.
  - **Signal fidelity**: `sys_lsm_file_open` matches sensitive paths parent-directory-aware (`etc/{shadow,gshadow,sudoers}`, `proc/kallsyms`, `dev/kmem`, `<pid>|self/mem`); `sys_tp_exec`/`sys_lsm_bprm` flag service-to-shell role mismatches (`SYS_PFLAG_SHELL_FROM_SVC`, e.g. `nginx`/`postgres`/`redis-server`/`java`/`node` spawning shells or network tools); `sys_tp_io_uring_submit` tracks async `CONNECT`, `OPENAT`, `OPENAT2`, `SOCKET`, and `URING_CMD` submissions.
  - **8 behavioral classes**: monotonic per-process counters feed the same 64-D `int8` 3-layer residual GELU MLP (`64->32->16->8`, `float_ops=0`) classifying `benign_sys`, `priv_escalation`, `mem_corruption`, `code_injection`, `fileless_exec`, `container_escape`, `kernel_tamper`, and `cred_exfil_shell`.
- **Two-Stage Fast Pre-Filter & Burst Control**:
  - `--fast-filter=true` (default; auto-disabled with `--record-features` or `--audit-all`) hashes a per-process risk signature (`sys_risk_sig_part*`, including `sys_u32_bucket(ps->sock_connect_count)` so outbound bursts after sensitive reads always re-evaluate) and skips unchanged low-risk paths (`syn4ps3_sys_fast_filter_skip_total`). On Linux 7.0 (`eval_stride=1`), `socket_connect_lo` drops from `13,247` to `2,142 ns/op` (**6.18x**) and `mprotect_rw_rx` from `54,716` to `8,494 ns/op` (**6.44x**), with `ring_drop=0` and `reentrant_skip=0`.
  - `--eval-stride` gates inference frequency on bursty syscalls and updates live via `sys-policy`.
- **Per-Cgroup Multi-Model Routing & Kubernetes GitOps**:
  - `sys_cg_policy_map` (`BPF_MAP_TYPE_HASH`, 1,024 entries × 8-byte `struct sys_cgroup_policy`) routes individual cgroups/pods to distinct model slots (`0..3`, `SYS_MAX_MODELS=4`) with independent enforcement modes, policy masks, and confidence thresholds (`SetCgroupPolicyPinned` always enforces `SysCGPolicyFlagActive`). Managed via `sys-cg-policy`, `--model-slot <id>=<path>`, MCP `sys_cg_policy`, or Kubernetes annotations.
  - `--k8s-auto` runs a zero-dependency stdlib HTTPS/TLS node-scoped pod informer (`internal/sysmeta/k8s_watcher.go`) that enriches alerts with pod/container/image metadata and reconciles `sys_cg_policy_map` from workload pod annotations: `syn4ps3.66723067.io/model-slot`, `syn4ps3.66723067.io/enforce`, `syn4ps3.66723067.io/conf-threshold`, and `syn4ps3.66723067.io/policy-mask`.
- **Identity Hardening, Taint Inheritance & Staged Autopilot**:
  - **Immutable binary allowlist (`sys_allow_inode_map`)**: keys on `(dev, ino)` resolved from `mm->exe_file->f_inode` so `prctl(PR_SET_NAME)` comm spoofing cannot bypass LSM rules (`--allow-binary` / `sys-allowlist --binary`).
  - **Cross-process taint lineage**: parent→child taint propagates across `sched_process_fork` via a shared per-cgroup map (`sys_cgroup_map`) with decay.
  - **Staged Audit→LSM Autopilot (`internal/sysmeta/autopilot.go`)**: `--autopilot` (`--autopilot-soak`, `--autopilot-max-deny`) observes each cgroup in audit mode, records container-mount-namespace-safe `(dev, ino)` binary identities via direct `os.Stat("/proc/<pid>/exe")` (`ResolvePIDExeInode`), auto-allowlists observed benign binaries, promotes clean cgroups to `SysEnforceLSM`, and reverts to audit on an `lsm_deny` spike without flapping.
- **Wall-Clock SIEM Alerts & Durable mTLS Sink**:
  - `internal/sysmeta` resolves cgroups (`kubepods`, Docker, Podman, systemd), walks `/proc/<pid>/{stat,exe,cmdline}` up to 6 ancestors (`--lineage`), anchors monotonic `bpf_ktime_get_ns()` to host boot time (`KtimeToWallTime` for UTC `@timestamp` / OCSF `time`), and emits `container.image.name` in **JSON**, **OCSF v1.1.0** (`class_uid: 2004`), or **Elastic ECS 8.11** (`--alert-format`).
  - `internal/sysmeta/sink.go` delivers alerts asynchronously via `--alert-sink-url` (`webhook` | `elastic-bulk` | `otlp`) with a bounded disk spool (`--alert-spool-dir`, `--alert-spool-max-bytes`) and optional custom CA / TLS 1.2+ mTLS client auth (`--alert-sink-ca`, `--alert-sink-cert`, `--alert-sink-key`, `--alert-sink-insecure-skip-verify`).
- **Signed Models & Closed Loops (Host ↔ XDP ↔ Swarm)**:
  - **Ed25519 `"SYNS"` v2 envelopes & canary rollback**: 80-byte header (`magic + version=2 + reserved + uint64 LE epoch + 64-byte Ed25519 sig` over `header[0:16] || rawModel`) wraps the 2,928-byte model. `--sys-model-pubkey` and `--min-epoch` enforce fail-closed verification and monotonic anti-rollback on `sys-serve`, `sys-swap`, and `swarm-node`; `swarm-node` auto-rolls back if `syn4ps3_sys_lsm_deny_total` spikes during `--canary-window`.
  - **Bidirectional Host ↔ XDP quarantine (`--xdp-pin-dir`)**: high-confidence `fileless_exec`/`code_injection`/`cred_exfil_shell` alerts quarantine the remote peer in XDP `v2_flow_map` with TTL expiry (`--quarantine-ttl`, resetting windowed flow counters/history on release) and monotonically raise `v2_ctrl_map.conf_threshold` up to the `220` cap without lowering higher configured thresholds (`TightenXDPFromSysPinned`), while XDP-dropped peers sync every 1s into `sys_suspect_peer_map` to taint local processes (`syn4ps3_sys_xdp_peer_taint_total`). Managed via `sys-quarantine` and MCP `sys_quarantine`.
  - **Swarm model distribution**: `BlobKindSysModel = 2` (`kind="sys_model"`) streams signed 2,928-byte models across `SYNK` peers (`--sys-pin-dir`).
- **Model Calibration & Verification Gates**:
  - **Bundled workload models**: Slot 0 balanced IAT-invariant default (`testdata/v2_sys_model.json`, 17 IAT columns `f10, f48..f63` zeroed, `shifts=8,6,6`, byte-synced into the Helm chart), Slot 1 JIT/compiler-tolerant (`testdata/v2_sys_model_jit.json`), and Slot 2 strict ingress/DB (`testdata/v2_sys_model_strict.json`).
  - **CI & live gates**: `0/600` high-confidence real-host benign baseline FP (`testdata/v2_sys_benign_baseline.csv`), `0/246` full & `0/72` 30%-split real 8-class corpus benign FP with `99.58%–100%` attack recall (`testdata/v2_sys_real_corpus.csv`, 1,193 vectors), `10/10` (`98.8%–99.6%`) `examples/05-kernel-event-guard`, `make test-sys-redteam` (6/6 incl. live `io_uring` 16-SQE probe), `make test-sys-swarm`, and cgroup-scoped `make eval-sys-blind` (**`0.00%` `0/500` blind benign FP**, `11` autopilot promotions, **`5/5` unseen OOD attacks caught**, `667/667` wall-clock ECS alerts delivered).
- **`[sys]` CO-RE bundle metrics & safety boundary**: **15 BPF maps**, 22 stat counters (`SYS_STAT_MAX=22`), verifier `processed=93..80,415`, `stack=16..72 B` on x86_64 Linux 7.0 (`93..83,404`, `16..72 B` on arm64 Linux 6.8). Default enforcement is `audit`; PID 1, kernel threads, and the tracer itself are hard-exempted in kernel space. Enforcement is a heuristic fixed-point classifier over observable counters—treat it as defense-in-depth alongside standard OS/container isolation rather than a sole containment boundary.

## Verified CO-RE eBPF Program Inventory (Linux 7.0.0-44-generic)

All 38 CO-RE eBPF programs (6 `v1` + 4 `v2` + 4 `plugins` + 24 `sys`) compile with `clang -O2 -g -Wall -Werror` against BTF-generated `bpf/vmlinux.h` and pass `sudo ./bin/syn4ps3 verify` with `float_ops=0` (38/38 verified on Linux 7.0 x86_64 and on real Linux `6.8.0-147-generic` aarch64 via `make verify-arm64`). On Linux 7.0 x86_64 the 24 `sys` programs span **58..3,994 bytecode insns**, **93..80,415 processed insns**, and **16..72 B stack**; on aarch64 Linux `6.8.0-147-generic` they verify with **93..83,404 processed insns** and **16..72 B stack**:

| Bundle | Program | Role | Bytecode Insns | Verified Insns | Stack | Peak States |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `v1` | `xdp_nn_prog` | v1 single-node 2-layer MLP (`16->8->4`) | 1,168 | 8,686 | 264 B | 110 |
| `v1` | `xdp_nn_offload_prog` | SmartNIC hardware-offloadable 2-layer MLP | 834 | 5,134 | 200 B | 40 |
| `v1` | `xdp_pass_prog` | Minimal `XDP_PASS` peer stub for native driver mode | 2 | 2 | 0 B | 0 |
| `v1` | `xdp_stage1_in_prog` | Chained inference Node A Layer 1 + `bpf_redirect` | 773 | 3,026 | 232 B | 43 |
| `v1` | `xdp_stage1_out_prog` | Chained inference Node A return redirect | 354 | 365 | 88 B | 9 |
| `v1` | `xdp_stage2_prog` | Chained inference Node B Layer 2 + `XDP_TX` | 913 | 3,828 | 184 B | 75 |
| `v2` | `xdp_v2_entry` | v2 entry, flow tracker, inline trigger, SipHash auth, dispatch | 6,924 | 17,152 | 232 B | 402 |
| `v2` | `xdp_v2_layer1` | Stage 1 (`64 -> 32`, GELU LUT via `bpf_loop`) | 149 | 1,138 | 72 B | 34 |
| `v2` | `xdp_v2_layer2` | Stage 2 (`32 -> 16` + pooled residual skip via `bpf_loop`) | 167 | 723 | 64 B | 36 |
| `v2` | `xdp_v2_layer3` | Stage 3 (`16 -> 8` + Softmax + swarm/FIB/fallback terminal) | 4,160 | 18,282 | 360 B | 257 |
| `plugins` | `mod_entropy_probe` | Byte histogram + entropy scorer + kernel threshold adapt | 1,155 | 3,602 | 168 B | 170 |
| `plugins` | `mod_xor_cipher` | Keyed XOR stream transform + 64-bit FNV-1a hash | 1,028 | 1,690 | 152 B | 47 |
| `plugins` | `mod_pattern_guard` | Dual-signature 4-byte DPI + optional `XDP_DROP` + adapt | 1,199 | 3,086 | 168 B | 173 |
| `plugins` | `mod_latency_beacon` | Kernel `ktime_ns`, SMP CPU ID, `ifindex`, hit counter | 989 | 1,486 | 120 B | 14 |
| `sys` | `sys_fentry_commit_creds` | `fentry/commit_creds` credential-change feature capture | 3,144 | 79,324 | 48 B | 887 |
| `sys` | `sys_tp_fork` | `sched_process_fork` process lineage tracking + taint inheritance | 109 | 180 | 16 B | 10 |
| `sys` | `sys_tp_exec` | `sched_process_exec` exec/argv feature capture | 3,706 | 80,304 | 48 B | 989 |
| `sys` | `sys_tp_exit` | `sched_process_exit` process teardown | 58 | 93 | 16 B | 8 |
| `sys` | `sys_tp_signal` | `signal_generate` signal/fault feature capture | 3,187 | 79,391 | 48 B | 894 |
| `sys` | `sys_tp_mprotect` | `sys_enter_mprotect` memory-protection changes | 3,174 | 80,050 | 48 B | 921 |
| `sys` | `sys_tp_memfd_create` | `sys_enter_memfd_create` fileless-exec indicator | 3,158 | 79,332 | 40 B | 886 |
| `sys` | `sys_tp_ptrace` | `sys_enter_ptrace` process-injection indicator | 3,158 | 79,332 | 40 B | 886 |
| `sys` | `sys_tp_unshare` | `sys_enter_unshare` namespace/escape indicator | 3,158 | 79,332 | 40 B | 886 |
| `sys` | `sys_tp_bpf` | `sys_enter_bpf` kernel-tamper indicator | 3,158 | 79,323 | 40 B | 885 |
| `sys` | `sys_tp_userfaultfd` | `sys_enter_userfaultfd` userfault exploitation indicator | 3,155 | 79,323 | 40 B | 886 |
| `sys` | `sys_tp_setns` | `sys_enter_setns` namespace-switch indicator | 3,158 | 79,332 | 40 B | 886 |
| `sys` | `sys_tp_io_uring` | `sys_enter_io_uring_setup` async-I/O attack-surface indicator | 3,155 | 79,323 | 40 B | 886 |
| `sys` | `sys_tp_process_vm_writev` | `sys_enter_process_vm_writev` cross-process memory-write indicator | 3,158 | 79,332 | 40 B | 886 |
| `sys` | `sys_lsm_bprm` | LSM `bprm_check_security` synchronous exec gate | 3,994 | 80,373 | 48 B | 1,016 |
| `sys` | `sys_lsm_file_open` | LSM `file_open` synchronous file-open gate | 3,606 | 80,223 | 72 B | 959 |
| `sys` | `sys_lsm_mprotect` | LSM `file_mprotect` synchronous mprotect gate | 3,497 | 80,050 | 56 B | 941 |
| `sys` | `sys_lsm_mmap` | LSM `mmap_file` synchronous mmap gate | 3,471 | 80,051 | 40 B | 940 |
| `sys` | `sys_lsm_setuid` | LSM `task_fix_setuid` synchronous privilege gate | 3,506 | 79,392 | 48 B | 910 |
| `sys` | `sys_lsm_ptrace` | LSM `ptrace_access_check` synchronous ptrace gate | 3,458 | 79,318 | 40 B | 903 |
| `sys` | `sys_lsm_socket_connect` | LSM `socket_connect` synchronous network gate (IPv4 & IPv6 peer tracking) | 3,646 | 80,415 | 72 B | 957 |
| `sys` | `sys_lsm_bpf` | LSM `bpf` synchronous BPF-gate | 3,458 | 79,319 | 40 B | 903 |
| `sys` | `sys_lsm_kmod` | LSM `kernel_module_request` kernel-module gate | 3,458 | 79,318 | 40 B | 903 |
| `sys` | `sys_tp_io_uring_submit` | Tracepoint `io_uring/io_uring_submit_req` CO-RE post-setup submission opcode capture (`CONNECT`/`OPENAT`/`OPENAT2`/`SOCKET`/`URING_CMD`; optional when `CONFIG_IO_URING` is absent) | 3,249 | 78,824 | 48 B | 933 |

### Multi-Distro Verified Kernel Matrix

All 38 CO-RE programs and the 24-test `internal/bpf` suite (`BPF_PROG_TEST_RUN` + `LoadAndAttachSys`) are verified live across 6 real Linux kernels spanning 5 distributions and 2 architectures:

| Distro | Arch | Kernel | Active LSMs | `syn4ps3 verify` | `bpf.test` |
| --- | --- | --- | --- | :---: | :---: |
| Ubuntu 26.04 | `x86_64` | `7.0.0-48-generic` | `...,bpf` | 38/38 | 24/24 PASS |
| Debian 13 (trixie) | `x86_64` | `6.12.111+deb13-cloud-amd64` | `...,apparmor,bpf,...` | 38/38 | 24/24 PASS |
| Alpine Linux 3.22 | `x86_64` | `6.12.110-0-virt` | `lockdown,capability,landlock` (no `CONFIG_BPF_LSM`) | 29/38 + 9 LSM skipped | 24/24 PASS |
| Ubuntu 24.04.5 LTS | `x86_64` | `6.8.0-142-generic` | `lockdown,capability,landlock,yama,apparmor` | 38/38 | 24/24 PASS |
| Ubuntu 24.04 LTS | `arm64` | `6.8.0-147-generic` (QEMU) | `lockdown,capability,landlock,yama,apparmor` | 38/38 | 24/24 PASS |
| Rocky Linux 9.8 (RHEL 9) | `x86_64` | `5.14.0-687.10.1.el9_8.0.1.x86_64` | `...,selinux,bpf` (`PREEMPT_LAZY` `trace_entry`) | 38/38 | 24/24 PASS |

Compatibility notes discovered and hardened via live guest testing:
- **RHEL 9 / Rocky 9 (`PREEMPT_LAZY`)**: `sys_tp_*` syscall tracepoints use CO-RE `struct syscall_trace_enter` (rather than `trace_event_raw_sys_enter`) and `sys_tp_io_uring_submit` uses CO-RE `struct trace_event_raw_io_uring_submit_req` guarded by `__builtin_preserve_field_info`, avoiding offset drift from `common_preempt_lazy_count`.
- **Minimal `-virt` kernels (Alpine 3.22)**: `VerifySysAll` and `LoadAndAttachSys` degrade cleanly when `CONFIG_BPF_LSM`, `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` (`fentry`), `CONFIG_IO_URING`, or `CONFIG_USERFAULTFD` are absent.

## BPF Map Inventory

### v1 Maps (`bpf/xdp_nn.c`)
- `model_map` (`ARRAY`, 2 × `struct nn_model`): double-buffered v1 weights.
- `active_map` (`ARRAY`, 1 × `struct active_cfg`): active slot (`0|1`) + ringbuf telemetry toggle.
- `chain_map` (`ARRAY`, 1 × `struct chain_cfg`): L2/L3 routing metadata for 2-node chained inference.
- `dedup_map` (`LRU_HASH`, 16,384 × `struct peer_state`): `(src_ip, src_port)` hybrid dedup/replay cache with automatic LRU eviction.
- `stats_map` (`PERCPU_ARRAY`, 9 × `u64`): lock-free per-CPU datapath counters.
- `events_rb` (`RINGBUF`, 256 KiB): 32-byte `syn_event` stream.
- `offload_model_map` (`ARRAY`, 1 × `struct nn_model`): dedicated hardware-offloadable weight map.

### v2 & Plugin Maps (`bpf/xdp_v2.c`, shared into `bpf/xdp_plugins.c` via `MapReplacements`)
- `v2_model_map` (`ARRAY`, 16 × 2,928 B `struct v2_model`): 8 models × 2 atomic double-buffered slots.
- `v2_ctrl_map` (`ARRAY`, 8 × `struct v2_model_ctrl`, shared with plugins): `active_slot`, `policy_mask`, `update_seq`, `inline_enforce`, `eval_stride`, `conf_threshold`, `inline_model_id`, and 128-bit SipHash key `(auth_k0, auth_k1)`.
- `v2_runtime_map` (`ARRAY`, 8 × `struct v2_runtime_state`, shared with plugins): `bpf_spin_lock`-protected 64-entry sliding anti-replay window (`last_seq`, `replay_mask`), `V2_ACT_AUTH_FAIL` rate-limit timestamp, and dynamic plugin-adapted `dyn_conf_thresh`.
- `v2_lut_map` (`ARRAY`, 1 × `struct v2_luts`): 256-entry `act_lut` (quantized GELU) + 256-entry `exp_lut` (Softmax).
- `v2_scratch_map` (`PERCPU_ARRAY`, 1 × `struct v2_scratch`): zero-contention per-CPU bridge across tail-called MLP stages.
- `v2_progs` (`PROG_ARRAY`, 4): tail-call table (`0=L1`, `1=L2`, `2=L3`).
- `v2_plugins` (`PROG_ARRAY`, 8): runtime hot-pluggable eBPF kernel module slots (`0..7`).
- `v2_plugin_cfg_map` (`ARRAY`, 8 × `struct v2_plugin_cfg`, shared with plugins): `active`, `param0..2`, `hits`, `anomaly_hits`, `ewma_score`, `last_score`, `adapt_thresh`, `adapt_step`, `adapt_events`.
- `v2_peer_map` (`ARRAY`, 8 × `struct v2_peer_route`): peer IPv4/port, `use_fib` flag, optional fallback MACs for `OP_SWARM_FORWARD`.
- `v2_flow_map` (`LRU_HASH`, 16,384 × `struct v2_flow_state`): per-source-IP temporal flow features and cached autonomous verdicts with LRU eviction.
- `v2_stats_map` (`PERCPU_ARRAY`, 24 × `u64`): lock-free per-CPU counters (`rx_valid` through `flow_err`, including split `ring_drop_swarm` and `ring_drop_fwd`).
- `v2_events_rb` (`RINGBUF`, 256 KiB): 32-byte `v2_event` telemetry stream.
- `v2_swarm_rb` (`RINGBUF`, 512 KiB): 216-byte `v2_swarm_event` dispatch stream to `swarm-node`.
- `v2_fwd_rb` (`RINGBUF`, 256 KiB): 280-byte `v2_fwd_fallback` zero-drop cold-ARP queue to `swarm-node`.

### sys Host/Kernel-Event Maps (`bpf/sys_v2.c`, 15 maps)
- `sys_model_map` (`ARRAY`, 4 × 2 double-buffered slots of `struct v2_model`): 4 concurrent sys models (`SYS_MAX_MODELS=4`).
- `sys_ctrl_map` (`ARRAY`, 4 × `struct sys_ctrl`): active slot, `enforce_mode` (default `audit`), `policy_mask`, `conf_threshold`, `eval_stride`, `audit_all`.
- `sys_cg_policy_map` (`HASH`, 1024 entries × 8-byte `struct sys_cgroup_policy` keyed by cgroup ID): per-cgroup/pod `policy_mask`, `enforce_mode`, `model_id` (`0..3`), `conf_threshold`, and `flags` overriding global policy.
- `sys_lut_map` (`ARRAY`, 1 × `struct v2_luts`): shared quantized GELU and Softmax LUTs.
- `sys_scratch_map` (`PERCPU_ARRAY`, 1 × `struct v2_scratch`): per-CPU feature/inference scratch.
- `sys_proc_map` (`LRU_HASH`): per-process 64-D monotonic-counter feature state.
- `sys_allow_pid_map`, `sys_allow_cgroup_map`, `sys_allow_comm_map`: PID, cgroup, and 16-byte comm allowlists (plus kernel-space PID 1/kthread/self exemptions).
- `sys_allow_inode_map` (`HASH`, 1024 entries, of `(dev, ino)` → `u8`): executable binary identity allowlist resolved from `mm->exe_file->f_inode`, defeating `prctl(PR_SET_NAME)` comm spoofing.
- `sys_cgroup_map` (`LRU_HASH`, 4096 entries): per-cgroup shared taint state inherited parent→child across `sched_process_fork` and decayed over time.
- `sys_suspect_peer_map` (`LRU_HASH`, 4096 entries, 16-byte unified IPv6/IPv4-mapped key → `struct sys_suspect_peer` with `CLOCK_BOOTTIME` expiry): peers flagged by XDP sync (`--xdp-pin-dir`, 1s poll) or CLI/MCP quarantine; consulted by `sys_lsm_socket_connect` to taint local processes.
- `sys_stats_map` (`PERCPU_ARRAY`, 22 counters, `SYS_STAT_MAX=22`): per-CPU evaluation/alert/enforcement counters, including `SYS_STAT_INODE_ALLOW_SKIP=18` (`syn4ps3_sys_inode_allow_skip_total`), `SYS_STAT_CGROUP_TAINT=19` (`syn4ps3_sys_cgroup_taint_total`), `SYS_STAT_FAST_FILTER_SKIP=20` (`syn4ps3_sys_fast_filter_skip_total`), and `SYS_STAT_XDP_PEER_TAINT=21` (`syn4ps3_sys_xdp_peer_taint_total`).
- `sys_events_rb` (`RINGBUF`): asynchronous alert/audit telemetry stream (`sys-watch`).
- `sys_samples_rb` (`RINGBUF`): raw feature-sample stream for `sys-record`/retraining.

## Security & Cryptographic Boundaries

1. **Full-Frame Domain-Separated Request & Hop-2 Authentication**: Every mutating or privileged v2 opcode (`OP_WEIGHT_DELTA`, `OP_POLICY_SET`, `OP_FLOW_RESET`, `OP_SWARM_INTENT`, `OP_PLUGIN_EXEC`, `OP_SWARM_FORWARD`) carries an 8-byte domain-separated SipHash-2-4 MAC (`V2_DOMAIN_CTRL = 0x01`) in `body[0..7]` computed over all 256 bytes plus a `bpf_spin_lock`-protected 64-entry sliding replay window in `v2_runtime_map`. Hop-1 `OP_SWARM_FORWARD` scrubs unused tail bytes (`body[92..255]`) and signs the forwarded packet under `V2_DOMAIN_FWD = 0x03`, which Hop 2 verifies before running inference or transmitting.
2. **End-to-End Return-Path Authentication**: XDP signs replies (`OP_SWARM_INTENT`, `OP_PLUGIN_EXEC`, and `OP_SWARM_FORWARD`) with a full-body domain-separated SipHash-2-4 MAC (`V2_DOMAIN_REPLY = 0x02`) in `body[24..31]` covering `magic`, `ack`, `body[0..23]`, and `body[32..255]`. `swarm-node` signs 264-byte `SwarmResult` return datagrams with SipHash-2-4 over bytes `[0..255]`, and `Coordinator` enforces an allowlist of configured node IPs plus an O(1)-memory 256-bit sliding replay window per node.
3. **Peer Mesh Authentication**: Every `"SYNK"` peer datagram (KV replication, quorum locks, digest gossip, snapshot pulls, and multi-KB blob chunks) is authenticated with SipHash-2-4, verified against the configured peer IP allowlist, and replay-checked per peer.
4. **Curated Plugin Surface, Sandboxed Actuation & Read-Only MCP Default**: Dynamic plugins load strictly from the compile-time verified CO-RE ELF catalog (`xdpplug_bpfel.o`) by name, filesystem actuators enforce kernel `os.Root` containment under `--root` with 64 KiB read / 64 MiB disk caps, and `mcp-serve` defaults to read-only mode (`--allow-mutations` required for mutating tools/ops, including `sys_cg_policy set/remove`).
5. **Sys Model Anti-Rollback**: `"SYNS"` v2 envelopes sign `header[0:16] || rawModel` with a monotonic `uint64` epoch; `swarm-node` workers and `sys-verify-sig`/`sys-serve`/`sys-swap` enforce `--min-epoch` floors and reject older validly-signed model replays, while `swarm-node` peers exchange signed v2 envelopes over `SYNK` chunks with `--sys-min-epoch`/`--sys-sign-epoch`.
