# syn4ps3 Use-Cases & Application Catalog

`syn4ps3` is not just a network packet classifier—it is a **generalized, microsecond-latency, kernel-level neural router, dynamic eBPF plugin fabric, and machine-speed binary swarm actuator**. Because its data plane executes quantized MLPs directly in Linux XDP (`~18–96 µs`) and in system-wide tracepoint/`fentry`/BPF LSM hooks (host/kernel-event behavioral scoring), communicates via 64-byte `int8` latent vectors with zero human-language serialization on the wire, dynamically loads eBPF modules without detaching XDP, and maintains self-healing distributed KV, quorum locks, and multi-KB binary blob/weight sync across L2 and strict `rp_filter=1` routed L3 networks, it unlocks workloads across 11 distinct domains.

---

## Domain 1: Zero-Human-Language LLM-to-Swarm & Multi-Agent Machine-Speed Orchestration

Traditional agent frameworks serialize JSON/Markdown over HTTP/TLS, parse text, spawn subshells, and burn tens to hundreds of milliseconds per hop. `syn4ps3` replaces the inner node-to-node loop with SipHash-2-4 authenticated 272-byte binary frames and 64-D quantized embeddings while still giving top-level LLMs a standard 20-tool MCP interface (`syn4ps3 mcp-serve`).

1. **Latent-Space Fleet Control by an Orchestrator LLM**
   - *How it works*: An LLM calls `swarm_dispatch_latent` or `swarm_fs_op`/`swarm_kv`/`swarm_lock`. On the wire, only a 64-byte `int8` intent vector + compact TLV operand traverses the network; each node's XDP 3-layer MLP decodes the action, confidence-gates it, and dispatches to the sandboxed actuator in ~34–340 µs.
   - *Why `syn4ps3`*: Eliminates prompt-injection surface on worker nodes (workers never parse natural language or execute arbitrary shell strings) and cuts multi-node control latency by 100–1,000×.
2. **Model-to-Model Zero-Prose State Relay (Neural Telemetry Pipelines)**
   - *How it works*: `swarm_latent_relay` harvests a node's quantized `/proc` metrics or file-hash embedding (`StateVec`, 64-D `int8`) and feeds it straight into another node's XDP MLP (`model_id=1`), or `swarm_kernel_forward` chains Node 1's hidden+output tensor (`h1 || h2 || out`) directly into Node 2's XDP hook in ~69–96 µs with zero userspace crossings.
   - *Why `syn4ps3`*: Two specialized models collaborate directly in vector space without ever decoding into English text.
3. **Sub-Millisecond Multi-Agent Critical-Section Arbitration**
   - *How it works*: Autonomous coding, infrastructure, or remediation agents sharing edge hosts acquire distributed quorum lease locks (`swarm_lock`) with strictly monotonic fencing tokens (`token`) before mutating shared configs, models, or sandboxed files.
   - *Why `syn4ps3`*: Prevents race conditions between concurrent AI agents; TTL expiry guarantees a crashed LLM/agent cannot deadlock the fleet.
4. **Federated / Swarm-Wide Live Weight Synchronization**
   - *How it works*: When one edge node adapts to local drift (`--auto-adapt` or `swarm_adapt`), an orchestrator or peer calls `swarm_blob_sync(kind="model", model_id=0)` to stream the updated 2,928-byte quantized `v2_model` over signed `SYNK` chunks; receiving peers verify SHA-256 and atomically hot-swap into their inactive `v2_model_map` slot with zero dropped packets. Host-event models use the same path with `kind="sys_model"` (`BlobKindSysModel = 2`) into peers' pinned `sys_model_map` (`--sys-pin-dir`).
5. **Instant Fleet-Wide Emergency Kill-Switch & State Snapshot**
   - *How it works*: Parallel `swarm_ping` (34–57 µs), `swarm_sys_metrics`, and `OP_POLICY_SET` broadcast tighten confidence gates or halt actuation across every node simultaneously before a misbehaving job can propagate.

---

## Domain 2: Autonomous Edge Security, Wire-Speed Defense & Threat Hunting

6. **Autonomous Inline Port-Scan, DDoS & C2 Mitigation at the NIC**
   - *How it works*: `v2-serve --inline-enforce` tracks per-source-IP temporal windows (EWMA IAT, packet sizes, port transitions, 16-packet history) in `v2_flow_map`, tail-calls the flow-calibrated 3-layer MLP (`testdata/v2_flow_model.json`) every `eval_stride` packets, and caches `XDP_DROP` verdicts directly in the driver hook while passing benign traffic (`v2-flows` inspects live state).
7. **Self-Hardening Closed-Loop Edge Defense (`mod_entropy_probe` + `--auto-adapt`)**
   - *How it works*: Hot-plug `mod_entropy_probe` with `adapt_thresh` and `adapt_step`. The instant a burst of encrypted/packed anomalous payloads hits a node, the eBPF plugin tightens `v2_ctrl_map[0].conf_threshold` in kernel space on the exact same packet, while `--auto-adapt` acquires distributed lock `"adapt-model-0"`, applies an atomic online weight micro-update, and replicates the audit state across the `SYNK` mesh.
8. **Zero-Downtime Ad-Hoc Binary Artifact & Exploit-Signature DPI**
   - *How it works*: During an active incident, an analyst or AI defender hot-plugs `mod_pattern_guard` into any open `v2_plugins[0..7]` slot via `swarm_plugin_load` with two simultaneous 4-byte signatures (e.g., `param0=0x7f454c46` `\x7fELF` and `param2=0x4d5a9000` Windows PE `MZ\x90\x00`, or protocol magic bytes / shellcode markers) and `param1=1` to drop matches at wire speed—without restarting XDP or dropping existing sessions.
9. **Encrypted Exfiltration & Covert-Channel Entropy Triage**
   - *How it works*: `mod_entropy_probe` scores payload randomness (`0..255`), printable ratios, zero-byte density, and byte transitions directly in XDP (`~36–41 µs`), separating plaintext protocol traffic (`score ~ 0–80`) from compressed/encrypted staging or tunneling payloads (`score >= 180`).
10. **Zero-Trust Cross-Subnet Micro-Segmentation Without Router Changes**
    - *How it works*: Because `OP_SWARM_FORWARD` uses Linux `bpf_fib_lookup()` with source-IP-honest headers (`ip->saddr` rewritten to each node's legitimate egress IP) and Hop-1/Hop-2 domain-separated SipHash-2-4 authentication, inspection hops chain cleanly across enterprise/cloud VPC routers enforcing strict `rp_filter=1`.
11. **Cryptographically Authenticated In-Band Incident Response**
    - *How it works*: Responders unblock falsely quarantined hosts live via SipHash-2-4 signed `OP_FLOW_RESET`, adjust enforcement thresholds via `OP_POLICY_SET`, or nudge decision boundaries via `OP_WEIGHT_DELTA`—immune to spoofed UDP packets or replay attacks.
12. **Dynamic Honeypot / Canary Decoy Routing**
    - *How it works*: Combine `OP_SWARM_INTENT` / `mod_pattern_guard` with sandboxed `swarm_fs_op` writes: suspicious probes trigger a confidence-gated canary record in replicated KV (`SYNK`) and drop/isolate the scanner while leaving legitimate hosts untouched.

---

## Domain 3: Distributed Systems, Consensus & Edge Infrastructure Control

13. **Microsecond Distributed Quorum Lease Locks for Edge Services**
    - *How it works*: Services or orchestrators use `swarm_lock` (`acquire`/`release`/`status`) over `"SYNK"` UDP `:9997` to coordinate single-writer tasks (leader election, cron deduplication, rolling certificate/key rotation, database compaction windows) with monotonic fencing tokens preventing stale-holder overwrites.
14. **Self-Healing Edge Configuration & Feature-Flag Plane**
    - *How it works*: Store compact binary config flags or routing epochs in `swarm_kv`. Under 30% packet loss or network partitions, 16-bucket hierarchical anti-entropy automatically heals only divergent buckets, and replicated Lamport GC watermarks prevent deleted flags from resurrecting after outages longer than 5 minutes.
15. **Atomic Zero-Downtime Multi-Node Artifact & Policy Rollout**
    - *How it works*: Acquire a cluster lock (`swarm_lock`), stream up to 64 KiB binary policies, lookup tables, or quantized models via `swarm_blob_sync` (SHA-256 verified), verify convergence via `swarm_kv(op="digest")`, and release the lock.
16. **Kernel-Level Clock Skew, CPU-Affinity & RSS Queue Telemetry**
    - *How it works*: Hot-plug `mod_latency_beacon` across fleet nodes and execute `swarm_plugin_exec` to measure raw `bpf_ktime_get_ns()`, executing SMP `cpu_id`, `ingress_ifindex`, and hit distribution directly from the NIC softirq context—pinpointing RSS imbalance or kernel jitter without userspace scheduling noise.
17. **Partition-Resilient Air-Gapped Site Synchronization**
    - *How it works*: Edge sites connected over intermittent links exchange signed `"SYNK"` digests when links return; nodes behind the GC horizon automatically replace stale state via `KVSyncOpFullSnapshot` without manual operator intervention.

---

## Domain 4: Split-Layer Distributed AI & Edge Neural Pipelines

18. **Zero-Copy Multi-Node Split-Layer Inference (`OP_SWARM_FORWARD` / v1 Chained XDP)**
    - *How it works*: Execute early feature extraction / Layers 1–3 on Node 1 in XDP, forward the quantized intermediate 64-D neural tensor directly through `bpf_fib_lookup()` to Node 2's XDP hook for Layers 4–6 (or a specialized classifier), and reply straight to the caller in ~69–96 µs—doubling effective network depth without userspace copies.
19. **Speculative / Cascaded Tiny-Model Fast-Path Routing**
    - *How it works*: Place a quantized 64->32->16->8 MLP in XDP in front of a heavy GPU or LLM inference service. High-confidence routine inputs (`conf >= 200/255`) are classified and answered directly in XDP in ~18–47 µs (`90k infer/s`); only low-confidence or ambiguous inputs (`conf < threshold`) are escalated to userspace/GPU—cutting GPU inference spend by an order of magnitude.
20. **Multi-Tenant 8-Model Concurrent Serving on a Single NIC**
    - *How it works*: Host up to 8 independent double-buffered models (`model_id = 0..7`) simultaneously inside `v2_model_map`, routing each incoming UDP packet by header `model_id` and hot-swapping any tenant's model independently (`v2-swap --model-id N`) with zero impact on the other 7 tenants.
21. **High-Throughput Batched Micro-Inference Engine (`OP_BATCH_INFER`)**
    - *How it works*: Pack 4 × 64-D quantized feature vectors into a single 272-byte UDP packet to execute **10,752 MACs across 12 tail calls** in ~38–47 µs (`90,173 infer/s`, `242.4 MMAC/s` on a single worker CPU core with zero GPU).
22. **Online Per-Node Drift Adaptation Without Cluster Redeploys**
    - *How it works*: Pair `v2-watch` / `v2-adapt` (or `swarm_adapt`) with a local feedback oracle to push SipHash-authenticated `OP_WEIGHT_DELTA` nudges to Layer-3 weights/biases in ~40–60 µs whenever local distribution shifts occur.

---

## Domain 5: Industrial IoT, Robotics, Autonomous Vehicles & Cyber-Physical Swarms

23. **Deterministic Sub-Millisecond Safety Reflexes (GC-Pause-Free)**
    - *How it works*: Encode 64-D sensor readings (IMU, lidar sector minimums, motor current, thermal gradients, battery cells) into `int8[64]` and classify directly in XDP (`float_ops=0`, zero garbage collector, zero dynamic allocation) to trigger immediate safety-stop or mode-switch verdicts in ~20 µs.
24. **Coordinated Drone / Robot Swarm Mutexes Over Lossy Mesh Links**
    - *How it works*: Robots sharing a narrow corridor, charging dock, or RF channel coordinate access via `swarm_lock` over `"SYNK"`, while `SYNK` anti-entropy self-heals shared mission KV state across 30%+ RF packet loss.
25. **Sensor-Fusion Latent Relay Between Heterogeneous Edge Controllers**
    - *How it works*: A vision or acoustic edge node distills raw sensor frames into a 64-D quantized embedding and transmits it via `OP_SWARM_FORWARD` directly to a planning/control node's XDP MLP with zero serialization overhead.
26. **Over-the-Air (OTA) Atomic Policy & Tiny-Model Updates to Field Nodes**
    - *How it works*: Distribute new 2,928-byte quantized control/anomaly models over `swarm_blob_sync` with SHA-256 verification and double-buffered atomic slot flips—so a field controller never reads half-updated weights mid-maneuver.

---

## Domain 6: High-Frequency Finance, Trading, Ad-Tech & Ultra-Low-Latency Risk Gates

27. **Pre-Trade / Pre-Bid Fixed-Point Risk & Anomaly Scoring in XDP**
    - *How it works*: Encode order-book microstructure or ad-auction bid features (spread, velocity, cancel ratio, notional exposure, burst rate) as 64-D `int8` vectors; score at `42k–90k infer/s` in ~18–47 µs via `OP_INFER` / `OP_BATCH_INFER` before the packet even allocates a Linux `sk_buff`.
28. **Deterministic Pre-Execution Kill-Switch (`OP_POLICY_ENFORCE`)**
    - *How it works*: Configure `policy_mask` to `XDP_DROP` runaway or anomalous order/bid classes directly at the NIC while passing normal classes via `XDP_TX`—eliminating kernel socket-queue tail latency during market spikes.
29. **Atomic Intraday Risk-Model Hot-Swaps (`OP_WEIGHT_DELTA` / `v2-swap`)**
    - *How it works*: Adjust risk-class bias thresholds intraday via SipHash-authenticated `OP_WEIGHT_DELTA` (40 µs, zero torn reads) or full `v2-swap` without restarting trading gateways.
30. **Wire-Speed Payload Obfuscation & Fast Integrity Checksumming**
    - *How it works*: Use `mod_xor_cipher` to apply keyed stream obfuscation and compute a 64-bit FNV-1a digest over up to 176-byte telemetry/quote payloads directly inside XDP (~40–59 µs RTT).

---

## Domain 7: Storage, Artifact Integrity & Sandboxed Edge Compute

31. **Sandboxed Multi-Node Config & Secret-Free Manifest Actuation**
    - *How it works*: `swarm_fs_op` writes, reads, stats, and lists files atomically (`tmp` + `rename`) across fleets strictly inside `--root`, rejecting absolute paths and `../` escapes at the actuator boundary (`SwarmStatusSandbox`).
32. **Multi-KB Binary Artifact Distribution with Disk Parity Verification**
    - *How it works*: Stream firmware fragments, eBPF lookup tables, policy bundles, or certificates (up to 64 KiB) between peers via `swarm_blob_sync(kind="file")`; peers verify SHA-256 and commit atomically into `blobs/<name>`.
33. **Pre-Storage Wire-Speed Payload Classification (Dedup / Compression / Malware Triage)**
    - *How it works*: Before persisting incoming chunks to edge storage, run `mod_entropy_probe` (skip compression on already high-entropy blobs `score >= 180` to save CPU!) and `mod_pattern_guard` (flag unexpected `\x7fELF` or `MZ\x90\x00` executable headers inside data uploads!).
34. **Zero-Shell Remote Diagnostics on Locked-Down Edge Appliances**
    - *How it works*: On minimal Linux appliances without SSH or interactive shells, `swarm-node` exposes strictly bounded `/proc` metrics (`swarm_sys_metrics`), sandboxed log inspection (`swarm_fs_op`), and XDP packet counters (`OP_STATS`) authenticated solely by 128-bit SipHash-2-4 keys.

---

## Domain 8: Telecom, 5G MEC, CDN & ISP Edge Scrubbing

35. **Per-Tenant Edge Scrubbing POPs with Live Multi-Model Routing**
    - *How it works*: Assign each customer/slice a `model_id` (`0..7`) and per-tenant `policy_mask` inside `v2_ctrl_map`; scrub DNS amplification (`dns_amp`), `burst_ddos`, `port_scan`, `c2_beacon`, and `crypto_miner` traffic at XDP driver speed.
36. **SmartNIC Silicon Offload Path (`xdp_nn_offload_prog`)**
    - *How it works*: Use `syn4ps3 probe` to discover hardware-offload-capable NICs (`XDP_FLAGS_HW_MODE`, verified on Linux `netdevsim`) and offload `xdp_nn_offload_prog` + `offload_model_map` directly onto SmartNIC silicon, freeing host CPU cores entirely.
37. **Hot-Swappable Per-POP DPI Rules Without BGP or Session Resets**
    - *How it works*: Load/unload/hot-swap `mod_pattern_guard` or `mod_entropy_probe` into `v2_plugins[0..7]` across geographically distributed POPs via `swarm_plugin_load` with zero XDP detach.

---

## Domain 9: Cyber Ranges, Adversarial ML & Kernel Research Labs

38. **Live Adversarial ML & INT8 Quantization Robustness Testbed**
    - *How it works*: Train float vs INT8 quantized 3-layer residual GELU models (`v2-train`, `v2-train-flow`), deploy in `v2-serve`, craft adversarial packet bursts/feature perturbations, and measure bit-exact kernel-vs-Go parity and Softmax confidence shifts via `v2-watch` NDJSON streams.
39. **Blue-Team vs Red-Team Online Weight-Poisoning & Defense Exercises**
    - *How it works*: Red team attempts spoofed `OP_WEIGHT_DELTA` injections, tail-byte operand tampering, `SwarmResult` forgeries, or replayed `update_seq` frames while blue team audits `auth_fail`, `ReturnAuthStats()`, and closed-loop `v2-adapt` counter-updates live.
40. **Reproducible Linux 7.0 eBPF Verifier, FIB Routing & Chaos Engineering Lab**
    - *How it works*: Use `make verify` (Clang Static Analyzer + UBSan/ASan + kernel verifier proof stats), `scripts/test_swarm_l3_routed.sh` (strict `rp_filter=1` + `bpf_fib_lookup`), and `tc netem` loss injection to teach or benchmark CO-RE eBPF, `bpf_loop`, ring buffers, and distributed anti-entropy protocols on a single laptop with zero special hardware.

---

## Domain 10: Creative, Experimental & Frontier Applications

41. **Learned / Neural Overlay Packet Routing**
    - *How it works*: Train `model_id=0` on live flow/latency/load telemetry so `OP_SWARM_FORWARD` dynamically selects which peer node or processing path receives the next neural hop based on real-time kernel state.
42. **High-Rate Scientific, Audio & RF Burst Triggering at the NIC**
    - *How it works*: Quantize 64-bin FFT spectra, seismograph windows, or software-defined radio (SDR) bursts into `int8[64]` UDP streams; XDP classifies and drops 99% of background noise at ~90k frames/s before PCIe/userspace buffers fill, emitting only high-confidence trigger events to `v2_events_rb`.
43. **Ultra-Low-Latency Multiplayer Game Anti-Cheat & State Arbitration**
    - *How it works*: Score 64-D player movement/input cadence telemetry vectors inside XDP (`OP_INFER` / `OP_BATCH_INFER`) at tick-rate speeds to flag aimbot/speedhack anomalies in ~20 µs while using `swarm_lock` to arbitrate cross-shard inventory transactions.
44. **Self-Evolving "Mesh of Models" Autonomous Organisms**
    - *How it works*: Combine `mod_entropy_probe` + `--auto-adapt` + `swarm_lock` + `swarm_blob_sync` + `OP_SWARM_FORWARD`: nodes continuously sense local anomalies, tighten their own XDP thresholds in-kernel, coordinate micro-updates via quorum locks, share evolved 2,928-byte weights across peers over `SYNK`, and chain inferences across each other with zero human text or central manual tuning.

---

## Domain 11: Host & Kernel-Event Behavioral Guard (`sys-*` tracepoint/`fentry`/BPF LSM)

45. **Audit-First Host Behavioral Triage**
    - *How it works*: `sys-serve` attaches 14 always-on tracepoint/`fentry` programs (fork/exec/exit/signal/mprotect/memfd/ptrace/unshare/bpf/userfaultfd/setns/io_uring/process_vm_writev + `commit_creds`) plus 9 optional BPF LSM hooks, scores each process with the 8-class 3-layer MLP, and emits alerts to `sys_events_rb` (`sys-watch`, `sys-procs`, `sys-stats`) without blocking anything in the default `audit` mode. IPv6 `socket_connect` peers are recorded in the sys event records.
    - *Why `syn4ps3`*: Fixed-point `float_ops=0` classification runs in kernel hooks, giving per-process behavioral context (e.g. `fileless_exec`, `code_injection`, `priv_escalation`) with no userspace polling.
46. **Scoped Rollout Before Enforcement (`--scope-cgroup` + allowlists)**
    - *How it works*: Limit the monitored/enforced blast radius with `--scope-cgroup`, `--allow-pid`, `--allow-cgroup`, `--allow-comm`, and `--allow-binary`; PID 1, kernel threads, and the tracer itself are hard-exempted in kernel space. The `(dev, ino)` binary identity allowlist closes `PR_SET_NAME` comm spoofing, and parent→child taint inherits across `sched_process_fork` via a shared per-cgroup taint map. Promote from `audit` to `lsm`/`signal-stop`/`signal-kill` only after validating telemetry. On high-confidence `c2_exfil`/`memory_corrupt`/`kernel_tamper` alerts, `--xdp-pin-dir` auto-quarantines the peer in a pinned XDP `v2_flow_map` with `--quarantine-ttl` (default `5m`); XDP-dropped peers sync back into `sys_suspect_peer_map` every 1s so local processes talking to flagged peers are tainted (`syn4ps3_sys_xdp_peer_taint_total`). `internal/sysmeta` enriches JSONL alerts with `"workload"` metadata (`runtime`, `namespace`, `pod_uid`, `pod_name`, `container_id`, `unit`) from Kubernetes/systemd/Docker/Podman cgroups via `--cgroup-root` and `--k8s-pod-meta`.
47. **Live Failsafe Revert & Closed-Loop Record-Retrain-Swap**
    - *How it works*: `sys-record` captures labeled feature samples for `sys-train --dataset`; the committed 600-vector real-host baseline (`testdata/v2_sys_benign_baseline.csv`) plus PyTorch QAT recalibration (`tools/qat_v2.py` → `export_weights.py` → `v2-quantize`) holds **0/600 (0.000%)** benign false positives with **640/640 (100.00%)** unseen 8-class recall, enforced by `TestSysModelRealBenignFalsePositiveGate` and `TestSysModelAnomalyRecallGate`. `make eval-sys-corpus` captures **1,193 real post-trigger Linux 7.0 kernel vectors across all 8/8 classes (`0..7`)** including 251 real `priv_escalation` vectors into `testdata/v2_sys_real_corpus.csv`; the recalibrated model passes `TestSysModelRealCorpusConfusionMatrixGate` with **0/246** full & **0/72** 30%-split benign FP and **94.12%–100%** full / **96.67%–100%** 30%-split recall across all 7 real attack classes `1..7`, plus `examples/05-kernel-event-guard` **10/10 PASS**. `sys-swap` atomically hot-swaps a pinned model slot (0..3), `sys-policy --enforce audit` (or MCP `sys_policy_set`) reverts enforcement live without detaching BPF programs, and the two-stage fast pre-filter (`--fast-filter=true` default) cuts `make bench-sys` (`eval_stride=1`) latency from `13,247` to `2,142 ns/op` on `socket_connect_lo` (**6.18x**) and `54,716` to `8,494 ns/op` on `mprotect_rw_rx` (**6.44x**) with `eval_count` `8,971 -> 1,140`. Signed `"SYNS"` models (`sys-keygen`/`sys-sign`/`sys-verify-sig`) are verified fail-closed with `--sys-model-pubkey`, and `swarm-node` canary rollback restores the prior slot if `syn4ps3_sys_lsm_deny_total` spikes during `--canary-window`.
48. **LLM/Agent-Driven Host Security Operations via MCP**
    - *How it works*: An MCP client reads `sys_stats`, `sys_procs`, `sys_allowlist list`, `sys_quarantine list`, and `sys_cg_policy list` read-only by default; mutating `sys_policy_set`, `sys_allowlist add/del` (including `binary`/`dev`/`ino` inode entries), `sys_quarantine add/remove`, and `sys_cg_policy set/remove` require `--allow-mutations` or explicit `--tools` opt-in, with structured JSON audit logs on `stderr`. Agents can also fan out signed `"SYNS"` v2 sys models across nodes via `swarm_blob_sync(kind="sys_model")`, enforce monotonic epoch floors (`--sys-min-epoch`/`--sys-sign-epoch` on `swarm-node`, `--min-epoch` on `sys-serve`/`sys-swap`/`sys-verify-sig`), and inspect active model digests via `syn4ps3_sys_model_info`.
    - *Why `syn4ps3`*: Exposes host behavioral telemetry and bounded policy controls to agents without granting raw shell access.
49. **Per-Cgroup / Per-Pod Multi-Model Host Policy Routing**
    - *How it works*: `sys_cg_policy_map` (`BPF_MAP_TYPE_HASH`, 1024 entries, 8-byte `struct sys_cgroup_policy`) routes individual cgroups/pods to distinct sys model slots (`0..3`, `SYS_MAX_MODELS=4`) with independent `policy_mask`, `enforce_mode`, `conf_threshold`, and `flags`. Load slots via repeatable `--model-slot <id>=<path>` on `sys-serve`, then manage mappings with `syn4ps3 sys-cg-policy` (`--cgroup`, `--model-id`, `--enforce`, `--policy-mask`, `--conf-threshold`, `--load-model`, `--list`, `--remove`) or MCP `sys_cg_policy`. For example, run a high-sensitivity model on a tenant namespace cgroup while keeping the node default in audit mode.
    - *Why `syn4ps3`*: Lets one node host heterogeneous workloads (strict tenant pods vs infrastructure pods) under tailored behavioral models and blast-radius policies without attaching multiple tracers.
50. **Structured OCSF / Elastic ECS SIEM Alerts with Process-Tree Lineage**
    - *How it works*: `internal/sysmeta.ResolveProcessLineage` walks `/proc/<pid>/{stat,exe,cmdline}` up to 6 ancestors. `--alert-format json|ocsf|ecs` and `--lineage` on `sys-serve`/`sys-watch` emit either OCSF v1.1.0 Detection Findings (`class_uid: 2004`) or Elastic ECS 8.11 alerts carrying process ancestry plus Kubernetes pod/container workload metadata; `make test-sys-redteam` validates an emitted OCSF `class_uid:2004` event live.
    - *Why `syn4ps3`*: Alerts land directly in existing SIEM/Elastic pipelines with standard schemas and parent/exec/cmdline context, without a translation shim in userspace.

---

## Capability-to-Use-Case Matrix

| `syn4ps3` Primitive | Measured Speed / Scale | Primary Use-Case Families |
| --- | --- | --- |
| `OP_INFER` / `OP_BATCH_INFER` | 42k–90k infer/s (`18–47 µs` p50), 2,688–10,752 MACs/pkt | Pre-trade risk, speculative AI fast-path, SDR/scientific triggers, game anti-cheat |
| `OP_POLICY_ENFORCE` + Inline Flow ML | Autonomous `XDP_DROP` on `v2_flow_map` | Edge DDoS/port-scan scrubbing, kill-switches, zero-trust enforcement |
| `OP_SWARM_INTENT` + `mcp-serve` (20 tools) | 34–340 µs end-to-end, zero text on wire | LLM-to-swarm orchestration, sandboxed FS/metrics actuation, model-to-model relay |
| `OP_PLUGIN_EXEC` + `v2_plugins[0..7]` | 28–79 µs RTT, zero-detach hot-plug | Ad-hoc dual-sig DPI, entropy triage, XOR/FNV hashing, kernel clock/CPU beacons |
| `OP_SWARM_FORWARD` (`bpf_fib_lookup` + `v2_fwd_rb`) | 69–96 µs L2/L3 (8–13× vs userspace), strict `rp_filter=1` | Split-layer distributed AI, cross-subnet inspection chains, sensor-fusion relay |
| `"SYNK"` KV + Quorum Locks + Blobs | 16-bucket anti-entropy (30% loss), GC watermark, 64 KiB blobs, `model` + `sys_model` kinds | Distributed locks, self-healing edge config, federated 2,928B XDP/sys model rollout |
| `xdp_nn_offload_prog` | Hardware-offloadable (`netdevsim` verified) | SmartNIC line-rate telecom/CDN scrubbing |
| `sys` tracepoint/`fentry`/BPF LSM (24 CO-RE progs, 15 maps) | 8 behavioral classes, `float_ops=0`, default `audit`, **1,193** real kernel vectors across all 8/8 classes, 0/600 workstation FP, 0/246 full & 0/72 split corpus benign FP, 94.12–100% full / 96.67–100% split real attack recall, fast-filter 6.18–6.44x (`2,142`/`8,494 ns/op`), +189 ns–38.5 µs syscall overhead | Host behavioral triage, scoped enforcement with inode allowlist, bidirectional XDP↔host quarantine, signed `SYNS` v2 models + epoch anti-rollback + canary rollback, cgroup workload enrichment, record/retrain loops, MCP sys ops |
| `sys_cg_policy_map` (per-cgroup multi-model routing) | 1024-entry `BPF_MAP_TYPE_HASH`, 4 model slots (`SYS_MAX_MODELS=4`), 8-byte policy record | Per-cgroup/per-pod model + enforcement routing, multi-tenant host guard |
| `sysmeta` lineage + OCSF/ECS alert output | OCSF v1.1.0 `class_uid: 2004`, Elastic ECS 8.11, `/proc` lineage up to 6 ancestors | SIEM/Elastic ingestion, incident triage with process ancestry |
| Phase 5 (`v0.8.0`) fidelity, autopilot, sink & blind benchmark | Parent-dir sensitive files, service→shell role mismatch (`SYS_PFLAG_SHELL_FROM_SVC`, `f29=120`), post-setup `io_uring` submit, `--k8s-auto` pod informer, staged `--autopilot` (soak → inode allowlist → LSM → revert on deny spike), durable alert sink (`webhook`/`elastic-bulk`/`otlp`, bounded spool), calibrated models (`shift3=6/7`, `0/600` benign FP, `98.8%–100%` recall, strict `>=99.58%`), blind benchmark `15,338` evals / `0.54%` FP / `14` promotions / `4/4` OOD / `94/94` ECS delivered | Production Kubernetes rollouts, autopilot enforcement promotion, durable SIEM delivery, independent validation |

---

## Honest Boundaries: When NOT to Use `syn4ps3`

Being explicit about architectural boundaries keeps deployments reliable:

- **Large Transformer / LLM Inference**: XDP runs fixed-point `int8` MLPs (up to 10,752 MACs/pkt across tail calls) with `float_ops=0` and strict eBPF stack/instruction budgets. Use `syn4ps3` as a microsecond front-end router/classifier/actuator *paired* with GPUs or LLMs via `mcp-serve`, not to run multi-billion-parameter LLMs inside the kernel.
- **Bulk Multi-Gigabyte File Replication**: `"SYNK"` chunked blobs are capped at 64 KiB (`65,536` bytes)—ideal for 2,928-byte quantized models, eBPF tables, manifests, and small artifacts, not multi-gigabyte media or container images.
- **Durable Disk-Backed Consensus Databases**: `KVMesh` is an ultra-lightweight in-memory LWW + quorum-lease coordination plane (with Lamport GC watermarks and bounded-memory GC). If you need disk-persisted ACID transactions across full cluster-wide power cycles, use etcd/Raft/SQLite and keep `syn4ps3` for real-time coordination.
- **Stateful NAT Firewalls Between Coordinator and Swarm Nodes**: `OP_SWARM_FORWARD` triangular replies arrive directly from Node 2's IP (`n2 -> coord`). This passes strict `rp_filter=1` on plain L3 routers and VPCs, but a stateful NAT box sitting in between that rejects unsolicited replies from a second peer IP would require symmetric relay instead.
- **Arbitrary Untrusted Bytecode Execution Over the Network**: Dynamic plugins load strictly by name from the compile-time verified CO-RE ELF bundle (`xdpplug_bpfel.o`). That is an intentional security boundary so a compromised coordinator key cannot inject unreviewed kernel code.
- **Host-Event ML Enforcement**: `sys-serve` classification is a heuristic fixed-point model over monotonic counters, not a formally verified MAC/audit engine. `audit` is the default; `lsm`/`signal-stop`/`signal-kill` are opt-in, best-effort, and can miss or delay short-lived processes or race with concurrent hooks. Use `--scope-cgroup`, per-cgroup `sys-cg-policy` mappings, allowlists, and `sys-policy` as blast-radius controls, and keep conventional kernel/LSM security tooling as the primary containment boundary. `"SYNS"` v2 epoch floors (`--min-epoch`/`--sys-min-epoch`) reject rollback replays but require the operator to advance the signed epoch whenever publishing a new model.
