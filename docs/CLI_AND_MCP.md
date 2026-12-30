# syn4ps3 CLI, MCP & Operations Reference

This guide documents all **49 CLI subcommands** (including 14 `sys-*` host/kernel-event commands), all **20 MCP JSON-RPC 2.0 tools**, the **4 hot-pluggable eBPF kernel modules**, the BYO-dataset/QAT/external-quantization helpers (`tools/export_weights.py`, `tools/qat_v2.py`), the public Go SDK (`pkg/syn4ps3`), Prometheus `/metrics`, least-privilege `systemd` units (`deploy/systemd/`), and the verification/benchmark harnesses.

---

## 1. Prerequisites & Build

- **Go Toolchain**: `go` `1.27.3+` (`CGO_ENABLED=0` builds run on Linux, macOS, and Windows using committed CO-RE eBPF objects).
- **Linux XDP Runtime**: Linux `5.8+` (v1 `BPF_MAP_TYPE_RINGBUF`) / Linux `5.17+` (v2 `bpf_loop` & plugins) with `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux`) and `CAP_BPF` + `CAP_NET_ADMIN` (tested and benchmarked on Linux `7.0`).
- **eBPF Regeneration & Netns Suites (Linux)**: `clang` (with BPF target), `bpftool`, `iproute2` (`ip`, `tc`), `python3`, `util-linux` (`mountpoint`), and `kmod` (`modprobe netdevsim`). No external `libbpf-dev` package is required (`bpf/bpf_compat.h` + `bpf/vmlinux.h` are self-contained).
- **Optional Python Export Environment (`.venv`)**: `tools/export_weights.py` needs only stdlib Python 3 for `--demo` and `.json` exports. For PyTorch (`.pt`/`.pth`) and NumPy (`.npz`) checkpoints, run `make python-env` (or `uv venv .venv && uv pip install --python .venv/bin/python --index-strategy unsafe-best-match -r tools/requirements-export.txt` / `python3 -m venv .venv && .venv/bin/pip install -r tools/requirements-export.txt`) to install CPU-only `torch` and `numpy`, then invoke `.venv/bin/python tools/export_weights.py ...` and verify with `.venv/bin/python -m unittest -v tools/test_export_weights.py`.

```bash
make build          # builds bin/syn4ps3 using committed CO-RE .o (no Clang needed)
make generate       # dumps bpf/vmlinux.h and runs go generate ./internal/bpf (v1/v2/plugins/sys)
make train          # trains & quantizes v1 4-class MLP -> testdata/weights_trained.json
make v2-train       # trains & quantizes v2 8-class, flow-calibrated, and swarm latent-router MLPs
make sys-train      # trains & quantizes the sys 8-class host-event model -> testdata/v2_sys_model.json
make python-env     # creates .venv with CPU-only torch + numpy for tools/export_weights.py (.pt/.npz)
make verify-static  # Clang Static Analyzer + UBSan/ASan (v1+v2+sys) + unprivileged static ELF audit
make verify         # verify-static + privileged Linux kernel verifier proof (38 progs)
make release-gate   # format check, cross-OS vet, unit tests (-race), tag-check tests
make clean          # removes bin/, dist/, and bpf/vmlinux.h
```

---

## 2. Complete CLI Subcommand Reference (50 Subcommands)

### v1 Compact XDP Engine (UDP `:9999`, `"SYN4"`)

| Subcommand | Key Flags | Purpose |
| --- | --- | --- |
| `serve` | `--iface`, `--mode` (`generic\|driver\|offload\|auto`), `--weights`, `--pin-dir` (`/sys/fs/bpf/syn4ps3`), `--telemetry` (`true`) | Attach v1 XDP MLP (`xdp_nn_prog` or `xdp_nn_offload_prog` in `offload` mode) |
| `serve-stage1` | `--in-iface`, `--out-iface`, `--mode`, `--weights`, `--pin-dir`, `--telemetry`, `--local-in-ip`, `--local-out-ip`, `--next-ip`, `--next-mac`, `--client-mac` | Attach chained 2-node inference Stage 1 (Node A: Layer 1 + `bpf_redirect`) |
| `serve-stage2` | `--iface`, `--mode`, `--weights`, `--pin-dir`, `--telemetry` | Attach chained 2-node inference Stage 2 (Node B: Layer 2 + `XDP_TX`) |
| `serve-udp` | `--listen` (`0.0.0.0:9999`), `--weights` | Userspace UDP baseline server implementing identical `"SYN4"` semantics for benchmarking |
| `stub` | `--iface`, `--mode` (`driver\|generic\|auto`), `--ready-file` | Attach minimal 2-instruction `xdp_pass_prog` stub on peer `veth` to unlock native `XDPDriverMode` |
| `send` | `--addr`, `--input` (16 `int8`), `--float-input` + `--scaler` (16 `float64`), `--samples`, `--seq`, `--local-port`, `--timeout`, `--retries`, `--weights` | Send v1 inference frame(s) (raw `int8` or `Scaler`-normalized `float64`) and optionally assert bit-exact parity against Go reference MLP |
| `bench` | `--addr`, `--count` (`2000`), `--warmup` (`100`), `--workers` (`1`), `--timeout`, `--retries`, `--input`, `--weights`, `--label` | Measure v1 throughput (pps) and p50/p95/p99 latency |
| `train` | `--seed` (`1337`), `--epochs` (`250`), `--out-weights`, `--out-samples`, `--dataset`, `--format` (`auto\|json\|jsonl\|csv`), `--scale` (`auto\|none\|maxabs\|minmax\|zscore`), `--labels`, `--split` (`0.8`), `--max-dataset-bytes` (`1 GiB`, `0`=unlimited), `--out-scaler` | Train and INT8-quantize a v1 4-class MLP on the built-in telemetry dataset or a user-supplied CSV/JSON/JSONL `--dataset` |
| `quantize` | `--in` (required), `--out-weights` (required), `--calib`, `--format`, `--scale`, `--scaler`, `--labels`, `--max-dataset-bytes`, `--json` | Quantize externally trained float64 v1 weights (`16->8->4`, e.g. from `tools/export_weights.py`) into XDP `int8`/`int32` format with optional calibration parity metrics |
| `swap` | `--pin-dir`, `--weights` | Atomically hot-swap v1 weights into inactive slot and flip `active_map[0]` |
| `stats` | `--pin-dir`, `--json` | Read per-CPU v1 counters and composite `(src_ip, src_port)` peer dedup cache |
| `watch` | `--pin-dir`, `--count`, `--timeout`, `--json` | Stream 32-byte `events_rb` telemetry events asynchronously (text or NDJSON) |
| `probe` | `--iface`, `--json` | Probe NIC drivers for `XDP_FLAGS_HW_MODE` SmartNIC offload support |
| `keygen` | `--out` (mode `0600`) or `--stdout`, `--force` | Generate a cryptographically random non-zero 128-bit SipHash-2-4 secret key |
| `verify` | `--json` | Audit `.BTF`/`.BTF.ext` metadata, zero float ops, and (on Linux with `CAP_BPF`/root) kernel verifier proofs across all **38 eBPF programs** |
| `version` | `--json` | Print build version, VCS commit, Go version, and OS/arch metadata (also `-v` / `--version`) |

### v2 Scalable Tail-Call Engine (UDP `:9998`, `"SYN5"`)

| Subcommand | Key Flags | Purpose |
| --- | --- | --- |
| `v2-train` | `--seed` (`2026`), `--epochs` (`200`), `--data-type` (`network\|ai_attacker`), `--out-weights`, `--out-samples`, `--dataset`, `--format` (`auto\|json\|jsonl\|csv`), `--scale` (`auto\|none\|maxabs\|minmax\|zscore`), `--labels`, `--split` (`0.8`), `--max-dataset-bytes` (`1 GiB`, `0`=unlimited), `--attack-pcap`, `--benign-pcap`, `--attack-ips`, `--stride`, `--min-packets`, `--max-samples-per-class`, `--synthetic-benign`, `--include-other-attacks`, `--out-dataset`, `--out-scaler`, `--json` | Train & INT8-quantize a v2 8-class residual GELU MLP on the built-in 8-class dataset, `--data-type ai_attacker` PCAP/flow captures, or a user-supplied CSV/JSON/JSONL `--dataset` |
| `v2-train-flow` | `--seed` (`4242`), `--epochs` (`220`), `--out-weights` | Train flow-calibrated v2 model matched to `v2_flow_to_features` live extractor |
| `v2-train-ai-attacker` | `--attack-pcap`, `--benign-pcap`, `--attack-ips`, `--dataset`, `--format`, `--scale` (`none`), `--stride` (`4`), `--min-packets` (`4`), `--max-pcap-bytes` (`1 GiB`, `0`=unlimited), `--max-dataset-bytes` (`1 GiB`, `0`=unlimited), `--max-samples-per-class` (`2000`, `0`=unlimited), `--synthetic-benign` (`0`=auto, `-1`=off), `--include-other-attacks`, `--seed` (`2026`), `--epochs` (`220`), `--split` (`0.8`), `--out-weights`, `--out-samples`, `--out-dataset`, `--out-scaler`, `--json` | Train & INT8-quantize a defensive `ai_attacker` XDP blocking model (`class 0 = benign_web`, `class 1 = ai_attacker`, `--policy-mask 0x02`) directly from attacker PCAP/PCAPNG captures (with early-preserving timeline sampling and automatic multi-protocol benign counterexamples) or pre-extracted datasets |
| `v2-train-swarm` | `--seed` (`7777`), `--epochs` (`200`), `--out-weights` | Train 8-action swarm latent-intent router (`testdata/v2_swarm_model.json`) |
| `v2-extract-pcap` | `--in` (required), `--out` (required), `--format` (`auto\|csv\|jsonl\|json`), `--data-type` (`network\|ai_attacker`), `--label`, `--ip-labels`, `--only-src-ips`, `--only-dst-ips`, `--stride`, `--min-packets` (`4`), `--max-samples`, `--max-pcap-bytes` (`1 GiB`, `0`=unlimited), `--include-syn5`, `--append`, `--json` | Extract bit-exact 64-D v2 flow features from classic `.pcap` or `.pcapng` captures (matching `bpf/xdp_v2.c` `v2_track_live_flow`; supports ingress-only IP filters and `ai_attacker` labels) for `v2-train --dataset`, `v2-train-ai-attacker`, or PyTorch QAT |
| `v2-quantize` | `--in` (required), `--out-weights` (required), `--calib`, `--format`, `--scale`, `--scaler`, `--labels`, `--max-dataset-bytes`, `--json` | Quantize externally trained float64 v2 weights (`64->32->16->8`, GELU+residual or ReLU-only, e.g. from `tools/export_weights.py`) into XDP `int8`/`int32` format with optional calibration parity metrics |
| `v2-serve` | `--iface`, `--mode` (`driver`), `--model0`, `--model1`, `--model2`, `--policy-mask` (`0x06`), `--inline-enforce`, `--eval-stride` (`8`), `--conf-threshold` (`80`), `--inline-model-id` (`0`), `--allowlist-cidrs`, `--auth-key-file` / `SYN4PS3_AUTH_KEY` / `--insecure-dev-key`, `--pin-dir`, `--metrics-listen` | Attach 4-stage tail-called v2 XDP engine with up to 3 initial models, inline defense policy, IPv4/IPv6 LPM CIDR allowlist, `SIGHUP` reload, and optional Prometheus `/metrics` endpoint |
| `v2-serve-udp` | `--listen` (`127.0.0.1:9998`), `--model0`, `--model1`, `--model2`, `--policy-mask` (`0x06`), `--inline-enforce`, `--eval-stride` (`8`), `--conf-threshold` (`80`), `--inline-model-id` (`0`), `--auth-key-file` / `SYN4PS3_AUTH_KEY` / `--insecure-dev-key`, `--metrics-listen` | Run unprivileged cross-OS userspace v2 (`"SYN5"`) UDP server with bit-exact parity to `bpf/xdp_v2.c` and optional Prometheus `/metrics` endpoint |
| `v2-send` | `--addr`, `--op` (`infer\|batch\|policy\|flow\|ping\|stats\|delta\|policy-set\|flow-reset`), `--data-type` (`network\|ai_attacker`), `--model-id`, `--samples`, `--float-input` + `--scaler` (64 `float64`), `--sample-idx`, `--batch-len`, `--weights`, `--target-ip`, `--auth-key-file` / `SYN4PS3_AUTH_KEY`, `--update-seq`, `--neuron`, `--bias-delta`, `--weight-delta`, `--policy-mask`, `--inline-enforce`, `--eval-stride`, `--conf-threshold`, `--inline-model-id`, `--timeout`, `--retries` | Execute any v2 inference (`--samples` or `--float-input --scaler`), telemetry, or SipHash-2-4 authenticated control opcode |
| `v2-swap` | `--pin-dir`, `--model-id`, `--weights` | Atomically hot-swap a full 2,928-byte v2 model into inactive slot and flip `v2_ctrl_map[model_id]` |
| `v2-rotate-key` | `--pin-dir`, `--auth-key-file` / `SYN4PS3_AUTH_KEY`, `--clear-grace` | Rotate the pinned 128-bit SipHash-2-4 auth key in `v2_ctrl_map` with zero-downtime grace window (retaining previous key until `--clear-grace`); `v2-serve`, `v2-serve-udp`, and `swarm-node` also rotate keys & hot-swap models in place on `SIGHUP` |
| `v2-allowlist` | `--pin-dir`, `--op` (`add\|del\|list`), `--cidr`, `--json` | Manage live IPv4/IPv6 `BPF_MAP_TYPE_LPM_TRIE` CIDR allowlist (`v2_allow4_map`, `v2_allow6_map`) bypassing autonomous inline ML drops without detaching XDP |
| `v2-stats` | `--pin-dir`, `--json` | Print aggregated per-CPU v2 counters (`rx_valid`, `tx_ok`, `policy_drop`, `inline_allow`, `inline_drop`, `allowlist_pass`, `tail_calls`, `weight_upd`, `policy_set`, `flow_reset`, `auth_fail`, `flow_pkts`, `ring_emit`, `ring_drop`, `ring_drop_swarm`, `ring_drop_fwd`, `flow_err`, `xdp_fwd`, `fib_hit`, `fib_fb`, `err`) |
| `v2-flows` | `--pin-dir`, `--data-type` (`network\|ai_attacker`), `--json` | Enumerate all live tracked IPv4 & IPv6 flows (20-byte collision-free `v2_flow_key`) in `v2_flow_map` with EWMA stats and cached `ALLOW`/`DROP` verdicts |
| `v2-watch` | `--pin-dir`, `--data-type` (`network\|ai_attacker`), `--count`, `--timeout`, `--json` | Stream 32-byte `v2_events_rb` events asynchronously |
| `v2-adapt` | `--pin-dir`, `--addr`, `--auth-key-file` / `SYN4PS3_AUTH_KEY`, `--model-id`, `--trigger-action` (`inline_drop`), `--target-neuron`, `--bias-delta`, `--start-update-seq`, `--max-updates`, `--timeout` | Closed-loop Observe(`v2_events_rb`) -> Decide -> Act(SipHash `OP_WEIGHT_DELTA`) controller |
| `v2-bench` | `--addr`, `--count` (`1000`), `--warmup` (`50`), `--batch-len` (`1..4`), `--samples`, `--label` | Benchmark v2 throughput (`pps`, `infer/s`, `MMAC/s`) and p50/p95/p99 latency |

### sys Host/Kernel-Event Neural Engine (tracepoint/`fentry`/BPF LSM)

| Subcommand | Key Flags | Purpose |
| --- | --- | --- |
| `sys-train` | `--seed` (`2026`), `--epochs` (`200`), `--dataset`, `--format` (`auto\|json\|jsonl\|csv`), `--scale`, `--label-col`, `--label-map`, `--max-dataset-bytes` (`1 GiB`, `0`=unlimited), `--out-weights` (`testdata/v2_sys_model.json`), `--out-samples`, `--out-scaler`, `--json` | Train & INT8-quantize the 8-class host-event MLP (`benign_sys`, `priv_escalation`, `mem_corruption`, `code_injection`, `fileless_exec`, `container_escape`, `kernel_tamper`, `cred_exfil_shell`) |
| `sys-serve` | `--weights`, `--model-slot <id>=<path>` (`1..3`), `--enforce` (`audit\|lsm\|signal-stop\|signal-kill`), `--policy-mask` (`0xFE`), `--conf-threshold` (`220`), `--eval-stride` (`1`), `--audit-all`, `--no-lsm`, `--scope-cgroup`, `--allow-pid`, `--allow-cgroup`, `--allow-comm`, `--allow-binary`, `--pin-dir` (`/sys/fs/bpf/syn4ps3_sys`), `--metrics-listen` (`127.0.0.1:9110`), `--node-name`, `--xdp-pin-dir`, `--fast-filter` (`true`), `--quarantine-ttl` (`5m`), `--cgroup-root` (`/sys/fs/cgroup`), `--k8s-pod-meta`, `--k8s-auto`, `--autopilot`, `--autopilot-soak` (`24h`), `--autopilot-max-deny` (`5`), `--alert-sink-url`, `--alert-sink-format` (`webhook\|elastic-bulk\|otlp`), `--alert-sink-index`, `--alert-sink-auth-env`, `--alert-spool-dir`, `--alert-spool-max-bytes`, `--alert-sink-ca`, `--alert-sink-cert`, `--alert-sink-key`, `--alert-sink-insecure-skip-verify`, `--sys-model-pubkey`, `--min-epoch`, `--alert-format` (`json\|ocsf\|ecs`), `--lineage`, `--record-features`, `--json` | Attach 15 Tier-1 tracepoint/`fentry` programs + 9 optional BPF LSM hooks (24 total), score processes with up to 4 MLP slots (default `audit` mode; PID 1/kthreads/self hard-exempted). Supports `(dev, ino)` binary allowlists (`--allow-binary`), live Kubernetes pod metadata & GitOps `syn4ps3.66723067.io/*` policy sync (`--k8s-auto`), audit→LSM autopilot (`--autopilot`), disk-spooled HTTP/mTLS ECS/OCSF/JSON alerts, fail-closed Ed25519 `"SYNS"` model verification, bidirectional XDP peer quarantine (`--xdp-pin-dir`), `SIGHUP` reload, and Prometheus `/metrics` |
| `sys-record` | `--weights`, `--out` (`.csv`/`.jsonl`), `--label` (`benign_sys`), `--filter-comm`, `--filter-cgroup`, `--duration` (`30s`), `--max-samples` (`2000`), `--pin-dir` | Record live 64-D feature samples for retraining with `sys-train --dataset` |
| `sys-watch` | `--pin-dir`, `--count` (`0`=stream), `--json` (default true), `--alert-format` (`json\|ocsf\|ecs`), `--lineage` | Stream pinned `sys_events_rb` alert/audit events as NDJSON, OCSF v1.1.0 Detection Findings (`class_uid: 2004`) or Elastic ECS 8.11 alerts with optional process-tree lineage |
| `sys-procs` | `--pin-dir`, `--limit` (`100`), `--json` | List tracked processes sorted by event count |
| `sys-stats` | `--pin-dir`, `--json` | Read pinned per-CPU sys counters and runtime/enforcement state |
| `sys-swap` | `--pin-dir`, `--model-id` (`0..3`), `--weights`, `--sys-model-pubkey`, `--min-epoch`, `--json` | Atomically hot-swap a pinned sys model slot (`--sys-model-pubkey` enforces fail-closed `"SYNS"` envelope verification; `--min-epoch` rejects `"SYNS"` v2 rollbacks) |
| `sys-policy` | `--pin-dir`, `--model-id` (`0..3`), `--enforce`, `--policy-mask`, `--conf-threshold`, `--eval-stride`, `--audit-all`, `--json` | Update pinned sys policy live (e.g. `--enforce audit` failsafe revert without detaching BPF) |
| `sys-allowlist` | `--pin-dir`, `--op` (`add\|del\|list`), `--pid`, `--cgroup`, `--comm`, `--binary`, `--dev`, `--ino`, `--json` | Manage sys PID/cgroup/comm/inode allowlists (`--binary` resolves an executable path to its `(dev, ino)` key; `--dev` + `--ino` must be paired) |
| `sys-quarantine` | `--sys-pin-dir`, `--xdp-pin-dir`, `--list`, `--add`, `--remove`, `--ttl` (`5m`), `--score` (`250`), `--target` (`both\|sys\|xdp`), `--json` | List/add/remove timed bidirectional sys↔XDP peer quarantine entries (`sys_suspect_peer_map` and pinned XDP `v2_flow_map`); requires exactly one of `--list`, `--add <ip>`, `--remove <ip>` |
| `sys-keygen` | `--out-priv`, `--out-pub`, `--force` | Generate an Ed25519 keypair for signed `"SYNS"` sys_model envelopes |
| `sys-sign` | `--model`, `--key`, `--out`, `--epoch` | Sign a sys model (JSON or raw 2,928-byte payload) into a `"SYNS"` envelope (`--epoch > 0` emits the 80-byte `"SYNS"` v2 header with monotonic anti-rollback epoch; `0` = v1 72-byte header) |
| `sys-verify-sig` | `--in`, `--pubkey`, `--min-epoch` | Verify a `"SYNS"` signed sys model envelope, enforce the `--min-epoch` anti-rollback floor, and print its model SHA-256 |
| `sys-cg-policy` | `--pin-dir`, `--cgroup`, `--model-id` (`0..3`), `--enforce` (`audit\|lsm\|signal-stop\|signal-kill`), `--policy-mask` (`0xFE`), `--conf-threshold` (`220`), `--load-model <id>=<path>`, `--list`, `--remove`, `--json` | Manage per-cgroup multi-model sys policies in `sys_cg_policy_map` (1024-entry `BPF_MAP_TYPE_HASH`): route individual cgroups/pods to model slots `0..3` with independent enforcement mode/mask/threshold; `--load-model` optionally loads a model into a pinned slot |

### Swarm Actuators & MCP LLM Bridge

| Subcommand | Key Flags | Purpose |
| --- | --- | --- |
| `swarm-node` | `--id`, `--iface`, `--mode` (`driver`), `--swarm-model`, `--infer-model`, `--root` (`$XDG_STATE_HOME/syn4ps3/sandbox`, `0700` `os.Root`), `--conf-threshold` (`60`), `--auth-key-file` / `SYN4PS3_AUTH_KEY`, `--pin-dir`, `--sys-pin-dir` (`/sys/fs/bpf/syn4ps3_sys`), `--sys-model-pubkey`, `--sys-model-privkey`, `--sys-min-epoch`, `--sys-sign-epoch`, `--canary-window`, `--canary-max-deny-spike` (`5`), `--sync-listen` (`ip:9997`), `--peers` (`id=ip:port,...`), `--fwd-peers` (`slot=ip:port[@fallback_mac],...`), `--auto-adapt`, `--allow-host-metrics`, `--metrics-listen` | Run a full XDP neural swarm worker node: XDP router + dynamic plugins + `v2_swarm_rb` actuator + `v2_fwd_rb` cold-ARP fallback + `SYNK` KV/lock/blob peer mesh + distributed `sys_model` hot-swap receiver (`--sys-pin-dir`; enforces `--sys-min-epoch` anti-rollback and signs outgoing v2 envelopes with `--sys-sign-epoch`) with fail-closed Ed25519 `"SYNS"` verification (`--sys-model-pubkey`), canary auto-rollback on `syn4ps3_sys_lsm_deny_total` spike (`--canary-window`, `--canary-max-deny-spike`), optional `--auto-adapt` & Prometheus `/metrics` |
| `swarm-exec` | `--nodes` (`name=ip:port,...`), `--action`, `--key`, `--value`, `--subop`, `--auth-key-file` / `SYN4PS3_AUTH_KEY`, `--timeout` | One-shot CLI fan-out of a SipHash-authenticated binary `OP_SWARM_INTENT` across swarm nodes |
| `mcp-serve` | `--nodes` (`name=ip:port,...`), `--auth-key-file` / `SYN4PS3_AUTH_KEY`, `--allow-mutations` (`false`), `--tools`, `--require-init` (`false`), `--audit-log` (`true`), `--timeout` (`500ms`), `--retries` (`2`), `--sys-pin-dir` (`/sys/fs/bpf/syn4ps3_sys`) | Run the **MCP JSON-RPC 2.0 stdio server** exposing swarm tools to any MCP-compatible LLM (read-only by default), including sys tools against the pinned sys tracer map dir |

---

## 3. MCP JSON-RPC 2.0 Tool Reference (`syn4ps3 mcp-serve`, 20 Tools)

`mcp-serve` negotiates MCP protocol versions `2024-11-05` and `2025-03-26` (`serverInfo.name = "syn4ps3-xdp-swarm"`) over newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (4 MiB max line cap, bounded concurrent dispatch, structured JSON audit logs on `stderr`). By default, **mutating operations are denied** unless `--allow-mutations` or an explicit `--tools` allowlist is supplied.

| # | Tool Name | Required Args | Optional Args | Behavior |
| :---: | --- | --- | --- | --- |
| 1 | `swarm_ping` | — | `nodes` | Direct kernel `XDP_TX` liveness ping returning RTT, `active_slot`, `kernel_ns` |
| 2 | `swarm_dispatch_latent` | `action` or `latent_vec` | `nodes`, `key`, `value`, `subop`, `model_id` | Dispatch raw 64-D `int8` latent embedding + binary TLV operand via signed `OP_SWARM_INTENT` |
| 3 | `swarm_fs_op` | `op` (`write\|read\|stat\|list`) | `nodes`, `path`, `content` | Atomic sandboxed FS operations across nodes; blocks absolute & `../` escapes (`status=1`) |
| 4 | `swarm_sys_metrics` | — | `nodes` | Harvest real Linux `/proc` metrics quantized into 64-D `int8` `state_vec` + 20B summary |
| 5 | `swarm_kv` | `op` (`get\|put\|del\|digest`) | `nodes`, `key`, `value` | Replicated LWW binary KV (`SYNK`) or cluster convergence digest + GC/anti-entropy telemetry |
| 6 | `swarm_latent_relay` | `source_node`, `target_node` | `source_action` (`sys_metrics`), `path`, `target_model` (`1`) | Zero-prose model-to-model relay: pipes `source_node`'s 64-D `state_vec` into `target_node`'s XDP MLP |
| 7 | `swarm_plugin_load` | `slot` (`0..7`), `module` | `nodes`, `param0`, `param1`, `param2`, `adapt_thresh`, `adapt_step` | Live hot-plug a verified CO-RE eBPF module into `v2_plugins[slot]` without detaching XDP |
| 8 | `swarm_plugin_unload` | `slot` (`0..7`) | `nodes` | Live unload eBPF module from `v2_plugins[slot]` |
| 9 | `swarm_plugin_exec` | `slot` (`0..7`) | `nodes`, `payload`, `payload_hex` | Execute hot-plugged kernel module directly in XDP via signed `OP_PLUGIN_EXEC` |
| 10 | `swarm_lock` | `op` (`acquire\|release\|status`), `lock` | `nodes`, `ttl_ms` (`5000`), `token` | Distributed quorum lease lock with strictly monotonic fencing tokens across `SYNK` mesh |
| 11 | `swarm_plugin_telemetry` | — | `nodes` | Read live kernel plugin counters (`hits`, `anomaly_hits`, `ewma_score`, `adapt_events`) + model `active_slot`, `conf_threshold`, `micro_updates` |
| 12 | `swarm_adapt` | — | `nodes`, `mode` (`config\|apply`), `slot`, `adapt_thresh`, `adapt_step`, `target_class`, `bias_delta`, `conf_step` | Configure in-kernel plugin adaptation thresholds or run a lock-coordinated atomic double-buffered online micro-update |
| 13 | `swarm_kernel_forward` | `source_node`, `target_node` | `peer_slot` (`0`), `source_model` (`0`), `target_model` (`1`), `action`, `latent_vec` | Zero-copy XDP-to-XDP 2-node neural forwarding via Linux 7.0 `bpf_fib_lookup` (L2 & strict `rp_filter=1` L3) with cold-ARP zero-drop fallback |
| 14 | `swarm_blob_sync` | `source_node`, `kind` (`model\|sys_model\|file`) | `model_id` (`0`), `path` | Stream multi-KB sandboxed file (up to 64 KiB) or live 2,928-byte `v2_model` (`kind="model"`) / sys model (`kind="sys_model"`, `BlobKindSysModel = 2`) over signed `SYNK` chunks with SHA-256 verification and atomic hot-swap |
| 15 | `sys_stats` | — | `pin_dir` | Read-only: live sys tracer per-CPU counters and enforcement state |
| 16 | `sys_procs` | — | `limit` (`1..256`, default `50`), `pin_dir` | Read-only: list tracked sys processes from the process map |
| 17 | `sys_policy_set` | — (at least one of `enforce_mode`, `policy_mask`, `conf_threshold`, `eval_stride`) | `model_id` (`0`), `pin_dir` | Mutating: update pinned sys enforcement policy live (e.g. revert to `audit`) |
| 18 | `sys_allowlist` | `op` (`list\|add\|del`) | `pid`, `cgroup_id`, `comm`, `binary`, `dev`, `ino`, `pin_dir` | `list` is read-only; `add`/`del` are mutating: manage sys PID/cgroup/comm/inode allowlists (`binary` resolves to `(dev, ino)`; `dev` and `ino` are paired) |
| 19 | `sys_quarantine` | `op` (`list\|add\|remove`) | `ip`, `target` (`sys\|xdp\|both`, default `both`), `ttl` (`5m`), `score` (`250`), `pin_dir` | `list` is read-only; `add`/`remove` are mutating: manage timed bidirectional sys↔XDP peer quarantine entries (`sys_suspect_peer_map` and pinned XDP `v2_flow_map`) |
| 20 | `sys_cg_policy` | `op` (`list\|set\|remove`) | `cgroup` (cgroup v2 path or numeric ID), `model_id` (`0..3`, default `0`), `enforce` (`audit\|lsm\|signal-stop\|signal-kill`, default `audit`), `policy_mask` (`0xFE`), `conf_threshold` (`0..255`, default `220`), `pin_dir` | `list` is read-only; `set`/`remove` are mutating: manage per-cgroup multi-model sys policies in `sys_cg_policy_map` |

### Example MCP Client Configuration

```json
{
  "mcpServers": {
    "syn4ps3-swarm": {
      "command": "/usr/local/bin/syn4ps3",
      "args": [
        "mcp-serve",
        "--nodes", "n1=10.99.7.2:9998,n2=10.99.8.2:9998",
        "--auth-key-file", "/etc/syn4ps3/swarm.key"
      ]
    }
  }
}
```

Pass `--allow-mutations` (or `--tools swarm_ping,swarm_fs_op,...`) to enable mutating operations (`sys_policy_set`, `sys_allowlist add/del`, `sys_quarantine add/remove`, and `sys_cg_policy set/remove` are gated as mutating; `sys_stats`, `sys_procs`, `sys_allowlist list`, `sys_quarantine list`, and `sys_cg_policy list` stay read-only).

### Example MCP JSON-RPC Calls

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"swarm_plugin_load","arguments":{"nodes":["n1"],"slot":1,"module":"mod_pattern_guard","param0":2135247942,"param1":0,"param2":1297780736,"adapt_thresh":3,"adapt_step":16}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"swarm_kernel_forward","arguments":{"source_node":"n1","target_node":"n2","peer_slot":0,"source_model":0,"target_model":1,"action":"sys_metrics"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"swarm_lock","arguments":{"nodes":["n1"],"op":"acquire","lock":"deploy-weights","ttl_ms":5000}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"swarm_blob_sync","arguments":{"source_node":"n1","kind":"model","model_id":0}}}
```

---

## 4. Dynamic eBPF Plugin Parameters Reference

| Module | `param0` | `param1` | `param2` | Returned Fields (`swarm_plugin_exec`) |
| --- | --- | --- | --- | --- |
| `mod_entropy_probe` | High-entropy cutoff (`1..255`, default `180`) | — | — | `entropy_score`, `high_entropy`, `adapt_triggered`, `len`, `printable`, `highbit`, `zeros`, `transitions` |
| `mod_xor_cipher` | 8-bit XOR key (`1..255`, default `0x5A`) | — | — | `xor_key`, `len`, `fnv64_hex`, `transformed_hex` |
| `mod_pattern_guard` | Primary 4-byte BE signature (default `0x7f454c46` `\x7fELF`) | `0`=report only, `1`=`XDP_DROP` on match | Secondary 4-byte BE signature (`0`=disabled, e.g. `0x4d5a9000` `MZ\x90\x00`) | `matched`, `adapt_triggered`, `sig_mask` (`1\|2\|3`), `matches`, `first_offset`, `signature_hex`, `signature2_hex` |
| `mod_latency_beacon` | — | — | — | `ktime_ns`, `cpu_id`, `ingress_ifindex`, `hits` |

---

## 5. Verification, Testing & Measured Performance

### Test & Benchmark Targets (`Makefile`)

| Target | Privilege | What It Verifies |
| --- | :---: | --- |
| `make verify` | `sudo` | Clang Static Analyzer + UBSan/ASan (120k v1 trials + 26.88M v2 MACs + sys feature/MLP harness + 256B/32B SipHash) + kernel verifier audit across all 38 CO-RE eBPF programs |
| `make test` | User | Unprivileged Go `-race` unit tests (`wire`, `nn`, `client`, `swarm` including 3-peer `SYNK` locking, bucketed anti-entropy, GC sweep, GC-watermark anti-resurrection, and coordinator forgery/replay rejection) |
| `make test-bpf` | `sudo` | Kernel `BPF_PROG_TEST_RUN` suite for v1 and v2 tail-call MLPs, SipHash tampering/replay, signed XDP reply MACs, and `TestVerifySysAll` sys program audit |
| `make test-sys` | `sudo` | [scripts/test_sys.sh](../scripts/test_sys.sh): sys tracepoint/`fentry`/LSM behavioral tracer E2E, default audit mode, PID 1/kthread/self exemptions, allowlists, anti-`PR_SET_NAME` inode allowlist proof, live `sys-policy` failsafe |
| `make test-sys-redteam` | `sudo` | [scripts/test_sys_redteam.sh](../scripts/test_sys_redteam.sh): live red-team bypass suite — LRU fork/exit churn (300 rapid children), fast-filter slow-drip escalation + OCSF `class_uid:2004` verification, `"SYNS"` v2 anti-rollback epoch 5 vs 3, live `sys-cg-policy` slot 1, live `sys-quarantine`, and Check 6 live `io_uring` async `IORING_OP_OPENAT` + `IORING_OP_CONNECT` raw-syscall probe (`16` SQEs) |
| `make test-sys-swarm` | `sudo` | [scripts/test_sys_swarm.sh](../scripts/test_sys_swarm.sh): live two-node `swarm-node` `SYNK` signed v2 (`epoch=2`) hot-swap (`active_slot 0 -> 1`) + `epoch=1` rollback rejection + `/metrics` scrape |
| `make test-e2e` | `sudo` | [scripts/test_netns.sh](../scripts/test_netns.sh): v1 native `XDPDriverMode`, dedup/replay, 50% loss retry, atomic swap, ringbuf `watch` |
| `make test-chain` | `sudo` | [scripts/test_chain.sh](../scripts/test_chain.sh): v1 3-netns 2-node chained inference (`bpf_redirect` + `XDP_TX`) |
| `make test-offload` | `sudo` | [scripts/test_offload.sh](../scripts/test_offload.sh): NIC capability probe + Linux `netdevsim` `xdpoffload` verification |
| `make test-v2` | `sudo` | [scripts/test_v2_netns.sh](../scripts/test_v2_netns.sh): v2 3-layer MLP, 4× batching, SipHash control ops, live port-scan autonomous `XDP_DROP`, closed-loop `v2-adapt`, throughput benchmark |
| `make test-swarm` | `sudo` | [scripts/test_swarm.sh](../scripts/test_swarm.sh): native `XDPDriverMode` 3-netns 14-tool MCP bridge, cold-ARP zero-drop (`retries=0`), zero-copy XDP forward, unattended `--auto-adapt`, dual-sig DPI, 4 KiB file & 2,928B model sync, 30% `tc netem` chaos |
| `make test-swarm-l3` | `sudo` | [scripts/test_swarm_l3_routed.sh](../scripts/test_swarm_l3_routed.sh): 4-netns 3-subnet **strict `rp_filter=1`** routed L3 `bpf_fib_lookup` forward + cross-subnet `SYNK` KV & quorum locking |
| `make bench-e2e` | `sudo` | [scripts/bench_netns.sh](../scripts/bench_netns.sh): v1 driver/generic XDP (+/- ringbuf) vs userspace UDP server |
| `make bench-v2` | `sudo` | [scripts/bench_v2_netns.sh](../scripts/bench_v2_netns.sh): v2 `64->32->16->8` native `XDPDriverMode` vs userspace UDP baseline across IPv4 & IPv6 (`batch=1` and `batch=4`) |
| `make bench-sys` | `sudo` | [scripts/bench_sys.sh](../scripts/bench_sys.sh): measured live Linux 7.0 per-syscall overhead of the sys eBPF overlay (`open_close`, `socket_connect`, `mprotect` with `eval_stride=1` and `4`) plus `fast-filter=false` vs `fast-filter=true` A/B at `eval_stride=1` |
| `make eval-sys-corpus` | `sudo` | [scripts/eval_sys_corpus.sh](../scripts/eval_sys_corpus.sh): capture **1,193** post-trigger Linux 7.0 real kernel vectors across all **8/8 classes (`0..7`)** (including 251 real `priv_escalation`) into `testdata/v2_sys_real_corpus.csv` and run the QAT confusion-matrix gate |
| `make eval-sys-blind` | `sudo` | [scripts/eval_sys_blind.sh](../scripts/eval_sys_blind.sh): cgroup-scoped independent blind benchmark measured on Linux 7.0 — `0.00%` (`0/500`) blind benign FP, `11` live autopilot promotions, `5/5` unseen OOD attacks caught (`memfd` `1`, CLI `unshare` `2`, 50ms slow-drip `nginx->python3` cred-exfil `14`, ctypes `ptrace` `5`, raw `io_uring` `1`), and `667/667` (`bad=0`) wall-clock ECS `@timestamp` lines delivered over HTTP (`BLIND_EVAL_OK`) |
| `make verify-arm64` | User (QEMU) | [scripts/verify_arm64_qemu.sh](../scripts/verify_arm64_qemu.sh): boot real Linux `6.8.0-147-generic` `aarch64` kernel in QEMU and verify all 38/38 CO-RE eBPF programs (`v1`, `v2`, `plugins`, `sys`) + `BPF_PROG_TEST_RUN` suites (including `TestVerifySysAll`) |
| `make vm-up` | User (QEMU/KVM) | [scripts/vmlab.sh](../scripts/vmlab.sh): boot isolated 2-VM lab (`source` + `target`) over a point-to-point L2 `eth-lab` link (`10.99.42.10/24` <-> `10.99.42.20/24`), deploy `bin/syn4ps3` to `/usr/local/bin/syn4ps3` on both VMs, and verify `eth-lab` connectivity |
| `make vm-status` | User | Print running state, PIDs, localhost SSH ports (`2221`/`2222`), `eth-lab` IPs, and live network mode (`isolated` or `exposed`) |
| `make vm-isolate` / `vm-expose` | User | Toggle hypervisor-enforced internet isolation (`QEMU -netdev user,restrict=on`): `vm-isolate` blocks all guest outbound internet/host routing while preserving `source <-> target` `eth-lab` traffic and host SSH; `vm-expose` restores outbound internet for package setup |
| `make vm-ssh-source` / `vm-ssh-target` | User | Open an SSH shell into the `source` (`127.0.0.1:2221`) or `target` (`127.0.0.1:2222`) VM using the lab keypair in `.vmlab/id_ed25519` |
| `make vm-down` / `vm-clean` | User | Stop both VMs (`vm-down`), or stop and remove `.vmlab/` overlays and seed ISOs while keeping the base image cache (`vm-clean`; set `VM_PURGE_CACHE=1` to purge the cache too) |
| `make test-all` | `sudo` | Complete verification + unit + BPF + `test-sys` + all E2E + benchmark pipeline |

### 2-VM Isolated Capture & XDP Lab (`make vm-up`)

[scripts/vmlab.sh](../scripts/vmlab.sh) provisions two unprivileged QEMU/KVM Ubuntu 24.04 cloud-image VMs with thin copy-on-write qcow2 overlays (`.vmlab/`):

| VM | Management NIC (`eth-mgmt`) | Isolated Data NIC (`eth-lab`) | Role |
| --- | --- | --- | --- |
| `source` | `127.0.0.1:2221` (SSH) | `10.99.42.10/24` (`52:54:00:42:01:10`) | Traffic generator (add extra source-IP aliases for multi-class `--ip-labels`) |
| `target` | `127.0.0.1:2222` (SSH) | `10.99.42.20/24` (`52:54:00:42:01:20`) | Ingress PCAP capture (`tcpdump -i eth-lab -Q in`) and inline `syn4ps3 v2-serve --iface eth-lab` |

- **Native XDP & packet fidelity**: `eth-lab` connects `source` and `target` over a local QEMU L2 socket (`127.0.0.1:19420`) with `virtio-net-pci` GSO/TSO/UFO/mergeable-rxbuf disabled (`ethtool -K eth-lab gro off lro off tso off gso off`), so native XDP attaches cleanly and packet lengths/IATs are not coalesced.
- **Internet isolation (`make vm-isolate` / `make vm-expose`)**: `vm-isolate` persists `isolated` in `.vmlab/net-mode` and restarts running VMs with QEMU `restrict=on` on `eth-mgmt`, enforcing no outbound internet/host routing in the hypervisor (cannot be bypassed by root inside the guest) while keeping `eth-lab` (`source <-> target`) and localhost SSH (`2221`/`2222`) working. `vm-expose` restores outbound internet for temporary `apt`/setup work; `VM_ISOLATED=1 make vm-up` boots isolated from the start.
- **Common overrides**: `VM_BASE_IMAGE` (reuse a local `.img`/`.qcow2` cloud image instead of downloading), `VM_ISOLATED` (`1` to boot isolated), `VM_CACHE_DIR` (default `/tmp/syn4ps3-vm-cache`), `VM_DIR` (default `.vmlab`), `VM_MEM_MB` (`1024`), `VM_CPUS` (`2`), `VM_SOURCE_SSH_PORT` (`2221`), `VM_TARGET_SSH_PORT` (`2222`), `VM_LINK_PORT` (`19420`), `VM_SOURCE_IP` (`10.99.42.10`), `VM_TARGET_IP` (`10.99.42.20`).
- **Capture -> extract -> train loop**:
  ```bash
  make vm-up
  # On target: capture ingress-only packets on eth-lab (-U flushes per packet)
  ./scripts/vmlab.sh ssh target "sudo tcpdump -U -i eth-lab -Q in -nn -s 128 -c 200 -w /tmp/benign.pcap"
  # Copy PCAP back, extract kernel-exact 64-D int8 features, and train for inline XDP (--scale none)
  scp -i .vmlab/id_ed25519 -P 2222 lab@127.0.0.1:/tmp/benign.pcap ./benign.pcap
  ./bin/syn4ps3 v2-extract-pcap --in ./benign.pcap --out ./flows.csv --label benign_web --stride 4 --min-packets 4
  ./bin/syn4ps3 v2-train --dataset ./flows.csv --scale none --out-weights ./my_xdp.json --out-samples ""
  # Or train a defensive ai_attacker XDP blocking model directly from an AI attacker PCAP:
  ./bin/syn4ps3 v2-train-ai-attacker --attack-pcap ./attacker.pcap --out-weights ./ai_attacker_xdp.json --out-dataset ./ai_attacker_dataset.csv
  # Serve inline on target to drop ai_attacker flows (class 1 = bit 0x02):
  # sudo ./bin/syn4ps3 v2-serve --iface eth-lab --mode driver --model0 ./ai_attacker_xdp.json --inline-enforce --policy-mask 0x02
  make vm-down
  ```

### Measured Linux 7.0 Performance Summary (veth `XDPDriverMode`, single worker)

| Workload | Measured Throughput / Latency | Notes |
| --- | --- | --- |
| v1 `16->8->4` MLP (`XDPDriverMode`) | ~66,666 pps (>3× userspace UDP) | Single worker, `xdp_pass_prog` peer stub |
| v2 `64->32->16->8` IPv4 (`XDPDriverMode`, `batch=1`) | 39,131 infer/s (105.2 MMAC/s), `p50=26 µs`, `p99=48 µs` | **2.13×** faster than userspace `v2-serve-udp` (`18,356 infer/s`, `p50=52 µs`) via `make bench-v2` |
| v2 `64->32->16->8` IPv4 (`XDPDriverMode`, `batch=4`) | 82,254 infer/s (221.1 MMAC/s), `p50=41 µs`, `p99=85 µs` | **1.60×** faster than userspace `v2-serve-udp` (`51,438 infer/s`, `p50=72 µs`) |
| v2 `64->32->16->8` IPv6 (`XDPDriverMode`, `batch=1`) | 39,876 infer/s (107.2 MMAC/s), `p50=21 µs`, `p99=47 µs` | **2.02×** faster than userspace IPv6 UDP (`19,772 infer/s`, `p50=49 µs`), zero IPv6 penalty |
| v2 `64->32->16->8` IPv6 (`XDPDriverMode`, `batch=4`) | 78,379 infer/s (210.7 MMAC/s), `p50=49 µs`, `p99=80 µs` | Full RFC 8200 UDP checksums in XDP vs userspace (`51,749 infer/s`, `p50=72 µs`) |
| `swarm_ping` (direct `XDP_TX`) | 34–57 µs RTT | Answered directly inside `xdp_v2_entry` |
| `swarm_kernel_forward` (L2 bridge, FIB) | 69–87 µs median RTT | 2-node 6-layer neural hop; **8–13× faster** than userspace `swarm_latent_relay` (677–910 µs) |
| `swarm_kernel_forward` (3-subnet L3, strict `rp_filter=1`) | 93–113 µs median RTT | Zero static MACs; live Linux 7.0 `bpf_fib_lookup()` (supports `AF_INET` and `AF_INET6`) |
| Cold-ARP packet #1 (`v2_fwd_rb`, `retries=0`) | 370 µs (packet #1) -> 117 µs (packet #2+) | Zero packet drops; ARP/NDP auto-warmed on packet #1 |
| `sys` overlay: `open_close_benign` | +189 ns/op | `make bench-sys` on Linux 7.0 x86_64 |
| `sys` overlay: `socket_connect_lo` (`fast-filter=false`) | `13,247 ns/op` | `make bench-sys` (`eval_stride=1`) |
| `sys` overlay: `socket_connect_lo` (`fast-filter=true`) | `2,142 ns/op` (**6.18x speedup**) | `make bench-sys` (`eval_stride=1`) |
| `sys` overlay: `mprotect_rw_rx` (`fast-filter=false`, `eval_stride=1`) | `54,716 ns/op` | `make bench-sys` |
| `sys` overlay: `mprotect_rw_rx` (`fast-filter=true`, `eval_stride=1`) | `8,494 ns/op` (**6.44x speedup**) | `eval_count`: `8,971 -> 1,140` (`fast_filter_skip=7,866`, `ring_drop=0`, `reentrant_skip=0`) |
| `sys` overlay: `mprotect_rw_rx` (`eval_stride=4`) | +31.9 µs/op (`eval_count=5,635`) | `make bench-sys`; stride reduces inference work on bursty syscalls |
| `sys` overlay ring/reentrancy health | `ring_drop=0`, `reentrant_skip=0` | Zero lost sys telemetry samples under all benchmark workloads |

### sys Model Calibration & Regression Gates
- **Bundled 4-slot workload models**:
  - Slot 0 balanced default (`testdata/v2_sys_model.json`, byte-synced into `deploy/helm/syn4ps3/files/v2_sys_model.json`): IAT-invariant QAT (`f10, f48..f63` zeroed, `shifts=8,6,6`) — `0/600` high-confidence real-host benign baseline FP (`testdata/v2_sys_benign_baseline.csv`), `0/246` full & `0/72` 30%-held-out real corpus benign FP with `99.58%–100%` attack recall (`testdata/v2_sys_real_corpus.csv`, 1,193 vectors across all 8/8 classes), and `10/10` (`98.8%–99.6%`) on `examples/05-kernel-event-guard`.
  - Slot 1 JIT/compiler-tolerant (`testdata/v2_sys_model_jit.json`, `shift3=7`): `0/600` high-conf benign FP, `100%` real corpus attack recall.
  - Slot 2 strict ingress/DB (`testdata/v2_sys_model_strict.json`, `shift3=7`): `0/600` high-conf benign FP, `>=99.58%` real corpus recall, `SYS_PFLAG_SHELL_FROM_SVC` confidence `>= 231`.
- **Independent blind benchmark (`make eval-sys-blind`)**: cgroup-scoped on Linux 7.0 — **`0.00%` (`0/500`)** blind benign FP, `11` live autopilot promotions, **`5/5`** unseen OOD attacks caught (`memfd`, `unshare`, 50ms slow-drip `nginx->python3` cred-exfil, `ptrace`, raw `io_uring`), and `667/667` (`bad=0`) wall-clock UTC ECS `@timestamp` alerts delivered over HTTP (`BLIND_EVAL_OK`).
- **CI gates**: `TestSysModelRealBenignFalsePositiveGate`, `TestSysModelAnomalyRecallGate`, `TestSysModelRealCorpusConfusionMatrixGate`, `TestSysModelHelmDefaultCopyInSync`, signed `"SYNS"` v2 epoch anti-rollback tests, and `.github/workflows/ci.yml` Helm `lint`/`template` + CLI-flag parity checks.

### Production Deployment & Observability
- **Helm v3 (recommended for Kubernetes)**: `deploy/helm/syn4ps3/` (OCI `oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3`) ships zero-touch with bundled Slot 0/1/2 `sys` models (`v2_sys_model.json`, `v2_sys_model_jit.json`, `v2_sys_model_strict.json`), optional Layer-1 XDP AI-attacker DaemonSet (`xdp.enabled=true`, audit-first `xdp.policyMask=0x00`, bundled `files/v2_ai_attacker_model.json`, automatic `sys-serve --xdp-pin-dir` wiring), RBAC, GKE-proven least-privilege DaemonSets (`privileged: false`, Unconfined AppArmor/seccomp for containerd), `helm test` hook Pod, persistent autopilot state (`--autopilot-state-file`), optional mTLS alert-sink Secret mount, `ServiceMonitor`, and `PrometheusRule`.
- **Raw manifests & systemd**: `deploy/k8s/` (multi-arch `scratch` image + XDP and `sys` DaemonSets) and `deploy/systemd/` (least-privilege Linux units including audit-first `syn4ps3-v2-ai-attacker.service`).
- **AI-attacker corpus & QAT pipeline**: `tools/prepare_aof_dataset.py` (streaming ingress-filtered water-fill dataset builder) and `tools/qat_v2.py` (LUT-aligned QAT with `--mask-features`, `--benign-weight`, `--lofo`, `--weight-decay`, and `--max-weight` power-of-2 shift bounds; see `docs/AI_ATTACKER_MODEL.md`).
- **Grafana & Prometheus**: `deploy/observability/syn4ps3-grafana-dashboard.json` (XDP v2 + `sys` panels) and `deploy/observability/syn4ps3-alerts.yml` (7 `syn4ps3_sys` rules covering `lsm_deny`, `cred_drift`, `mem_anom`, `ring_drop`, `lsm_attached`, `canary_rollback`, and `xdp_peer_taint`, plus metrics for `fast_filter_skip`, `model_info`, `sink_{delivered,spooled,errors}`, `autopilot_{promotions,reversions}`, and `k8s_sync_errors`).
- **SIEM & MCP integration packs**: `deploy/integrations/elastic/` (Elastic 9.x ECS template + 3 Elastic Security rules) and `deploy/integrations/mcp/` (20-tool MCP stdio profiles + defensive containment runbook).

### Operational Troubleshooting Notes
- **`ip netns exec` and `bpffs`**: Entering a mount-namespaced `netns` can hide host `/sys/fs/bpf`. All E2E scripts mount a private `bpffs` under `/run/syn4ps3-*-bpffs-$$` and clean it up on exit.
- **Native `XDPDriverMode` on `veth`**: Linux requires an XDP program on *both* ends of a `veth` pair for driver-mode `XDP_TX`; run `syn4ps3 stub --iface <peer-veth> --mode driver` on the peer side.
- **Host-event ML boundaries**: `sys-serve` defaults to `audit`; `lsm`/`signal-stop`/`signal-kill` are opt-in heuristic enforcement over fixed-point counters (short-lived processes and racy hooks can be missed or delayed). Use `--scope-cgroup`, `--allow-binary` (`(dev, ino)` inode allowlist defeats `PR_SET_NAME` comm spoofing), and PID/cgroup/comm allowlists for blast-radius control, and `sys-policy --enforce audit` as a live failsafe. PID 1, kernel threads, and the tracer itself are hard-exempted in kernel space. Counters `syn4ps3_sys_inode_allow_skip_total`, `syn4ps3_sys_cgroup_taint_total`, `syn4ps3_sys_fast_filter_skip_total`, `syn4ps3_sys_xdp_peer_taint_total`, and `syn4ps3_sys_canary_rollback_total` surface allowlist skips, inherited cgroup taint, fast-filter skips, XDP peer taints, and canary rollbacks in `/metrics`; `syn4ps3_sys_model_info{sha256="..."}` reports the active sys model digest. Signed `"SYNS"` verification with `--sys-model-pubkey` is fail-closed; `--fast-filter` is auto-disabled with `--record-features`/`--audit-all`, and `--cgroup-root`/`--k8s-pod-meta` enrich JSONL alerts with workload metadata.
- **Monotonic Anti-Replay on Coordinator Restarts**: `Coordinator` seeds `taskSeq` from a millisecond wall-clock counter so restarted MCP sessions stay strictly ahead of XDP's per-node `update_seq`. If manually invoking `v2-send` across multiple commands, pass increasing `--update-seq` values.
