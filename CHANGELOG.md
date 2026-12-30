# Changelog

All notable changes to syn4ps3 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
signed annotated tags (`vX.Y.Z`).

## [Unreleased]

### Changed

- **Port-invariant AI-attacker XDP model retrain & weight-bounded QAT (`tools/qat_v2.py`, `testdata/v2_ai_attacker_model.json`, `deploy/helm/syn4ps3/files/v2_ai_attacker_model.json`, `docs/AI_ATTACKER_MODEL.md`, `scripts/handoff_xdp_eval.sh`)**:
  Added `CosineAnnealingLR`, `--weight-decay 0.01`, and per-layer QAT weight bounding (`--max-weight 12.0`, `fc2/fc3 <= 7.5`) to prevent power-of-2 shift collapse on overlapping corpora, and retrained over all 81 captures (50 AOF + `https_dir_fuzz_train` + 30 benign incl. QUIC/HTTP3 and ArtexPot `:18002-18443`, `74,971` rows) with `--mask-features 7` (exact `unique_port_xor` port-number invariance, `max|w1[:,7]|=0`, `shifts=6,5,9`). Recovered INT8 `quant_accuracy=99.951%` (`max_abs_logit_err=221.9`), `1/23,314` (`0.0043%`) benign FP at `th=224` (`0.00%` across unseen-port `f7` stress sweep), `97.31%` overall attack recall at `th=224` (`omp`/`r3dfr0g` `99.94%`), and `87.61%` held-out single-port `:443` HTTPS fuzz recall (`17.16%` unseen slow HTTPS agent). Live `.vmlab` driver-mode XDP runs of the promoted model (`c2f57160…`, commit `51a5396`) at configured `--conf-threshold 224`: benign check `60/60` (`conf=243/255`, `inline_drop=0`); `omp` 240s kept benign HTTP/1.1 at `490/490` (`0` fail) with attacker `10.99.42.10` at `pred=1(ai_attacker) conf=244/255`, `131,167` attacker-flow inline drops and `8` attacker-flow allows (`131,175` flow pkts; global `inline_allow=1,666` includes `1,658` benign-loop packets) and `sys` quarantine `score=247` (final `v2-flows` snapshot shows `verdict=ALLOW`, consistent with the 60s verdict-TTL probation reset after traffic stopped—the inline-drop counter is the drop evidence); `r3dfr0g` 240s kept benign HTTP/1.1 at `485/485` (`0` fail) with attacker dropped (`verdict=DROP`, `conf=250/255`, `35,072` attacker-flow inline drops and `3` attacker-flow allows; `35,075` flow pkts; global `inline_allow=1,462` includes `1,459` benign-loop packets) and quarantined in `sys`+`xdp`. Also documented the live single-port `:443` URL-only negative control on `.vmlab-web` (`r3dfr0g` `36` HTTPS requests over `124.3s`, `402` pkts, `port_changes=0`, `pred=0 conf=129/255`, `0` drops, `214/214` benign HTTP/2 OK) confirming the L3/L4 low-and-slow boundary. Fixed handoff eval script bugs (benign loop heredoc/stdin conflict, `sys-quarantine` flag names, r3dfr0g non-ephemeral isolated `RUN_ROOT`, `v2-flows --data-type ai_attacker` telemetry).

### Added

- **Public Go SDK (`pkg/syn4ps3`) Ed25519 `"SYNS"` v1/v2 model signing & verification (`pkg/syn4ps3/sign.go`, `internal/nn/sys_sign.go`)**:
  Exposed zero-dependency Ed25519 keygen/loading (`GenerateSysModelKeypair`, `WriteEd25519KeypairFiles`, `LoadEd25519{Public,Private}Key`, `ParseEd25519{Public,Private}KeyHex`), canonical 2,928-byte binary model codecs (`EncodeV2ModelRaw`, `DecodeV2ModelRaw`, `V2ModelRawSize`), high-level model signing and fail-closed anti-rollback verification (`SignSysModel`, `SignSysModelWithEpoch`, `VerifySysModel`, `VerifySysModelWithEpoch`), raw/unwrap helpers, sentinel errors (`ErrSysModelNotEnvelope`, `ErrSysModelEpochRollback`), and `BlobKindSysModel`, while keeping `pkg/syn4ps3` 100% Go stdlib across all 5 OS/arch targets.
- **Persistent per-cgroup Autopilot state & Prometheus K8s sync error metric (`internal/sysmeta/autopilot.go`, `internal/metrics/prometheus.go`, `cmd/syn4ps3/sys.go`)**:
  Added `--autopilot-state-file` (`StatePath`, `LoadState`, `SaveState`, `ReapplyPromoted`) so soak timers, observed binaries/inodes, promoted, and reverted states survive DaemonSet restarts, plus `syn4ps3_sys_k8s_sync_errors_total` for `--k8s-auto` API health visibility.
- **Helm multi-model slot bundling & 6-kernel compatibility matrix (`deploy/helm/syn4ps3/`, `README.md`, `docs/ARCHITECTURE.md`)**:
  Bundled byte-synced Slot 1 (`v2_sys_model_jit.json`) and Slot 2 (`v2_sys_model_strict.json`) models into the default Helm ConfigMap (`sys.model.bundleExtraSlots`, overridable via `sys.model.extraSlots`), added `sys.autopilot.stateFile` volume wiring, and verified all CO-RE eBPF programs + 24-test `internal/bpf` suite across 6 real Linux kernels (Ubuntu 7.0 x86_64, Debian 13 6.12 x86_64, Alpine 3.22 6.12 `-virt`, Ubuntu 24.04 6.8 x86_64 & arm64 QEMU, Rocky Linux 9.8 5.14 backport).

### Fixed

- **Monotonic XDP sys-escalation threshold tightening (`internal/bpf/sys_loader.go`, `internal/bpf/sys_test.go`)**:
  `TightenXDPFromSysPinned` previously clamped `conf_threshold + bump` to `220`, silently lowering thresholds already above the cap (e.g. configured `224` -> `220`). It now uses `xdpTightenConfThreshold`, which raises thresholds only up to `220` and leaves `>=220` values unchanged, with a table test covering raise/clamp/above-cap/no-op cases.
- **RHEL 9 / Rocky 9 `PREEMPT_LAZY` CO-RE tracepoint relocations & Alpine `-virt` graceful fallbacks (`bpf/sys_v2.c`, `internal/bpf/sys_loader.go`, `cmd/syn4ps3/main.go`)**:
  Switched `sys_tp_*` syscall tracepoints from `struct trace_event_raw_sys_enter` to CO-RE `struct syscall_trace_enter` (fixing `-EACCES` on `sys_enter_mprotect` under RHEL 9's `common_preempt_lazy_count` layout) and switched `sys_tp_io_uring_submit` from hardcoded offset `32` to CO-RE `struct trace_event_raw_io_uring_submit_req` guarded by `__builtin_preserve_field_info`; made `VerifySysAll` and `LoadAndAttachSys` degrade cleanly on minimal kernels lacking `CONFIG_BPF_LSM`, `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` (`fentry`), or `CONFIG_USERFAULTFD`.
- **Kubernetes projected ServiceAccount token rotation & per-container image attribution (`internal/sysmeta/{k8s_watcher,resolver}.go`)**:
  Reloads projected ServiceAccount tokens automatically on mtime change or `401 Unauthorized` retry so `--k8s-auto` survives past the 1-hour bound-token expiry, and maps `containerID -> image` across regular, init, and ephemeral container statuses for multi-container pods.
- **Autopilot per-cgroup deny isolation & GitOps policy precedence (`internal/sysmeta/autopilot.go`, `cmd/syn4ps3/sys.go`)**:
  Isolated LSM deny spike reverts per cgroup (`PerCgroupDenies` + `RecordLSMDeny`) so a deny spike in one pod no longer reverts healthy promoted pods node-wide, and gave explicit `--k8s-auto` GitOps pod annotations precedence over autopilot mutations.
- **Alert sink mTLS cert hot-reload & multi-slot `SIGHUP` reload (`internal/sysmeta/sink.go`, `cmd/syn4ps3/sys.go`)**:
  Wired `tls.Config.GetClientCertificate` mtime reload plus `AlertSink.ReloadTLS()`, and updated `sys-serve`'s `SIGHUP` handler to hot-swap all configured model slots (`0..3`) and reload alert-sink TLS credentials without restart.
- **Helm custom `pubkeyKey` mount-path bug, CI flag-parity exemption removal, and `SECURITY.md` update (`deploy/helm/syn4ps3/templates/daemonset-sys.yaml`, `.github/workflows/ci.yml`, `SECURITY.md`, `deploy/k8s/`, `tools/release/tag-check_test.sh`)**:
  Matched the projected `sys-model-pubkey` Secret item `path` to `sys.signedModel.pubkeyKey`, removed the legacy `pending_wave2` flag exemption from CI (adding custom `pubkeyKey` mount-path assertions), updated `SECURITY.md` for `v0.9.x`/`v1.x` scope, and refreshed stale manifest/doc version references.

## [0.9.1] - 2026-12-16

### Changed

- **Reader-first documentation & simplified guides (`README.md`, `docs/{ARCHITECTURE,CLI_AND_MCP,USE_CASES,release}.md`, `deploy/{k8s,observability}/README.md`)**:
  Rewrote `README.md` around a plain-English overview, three clear capability pillars (XDP Network Defense, Host & Container Behavioral Security, Peer Mesh / SDK / MCP), an at-a-glance capability table, and four copy-paste quick starts; removed chronological `Phase N` walls from the architecture, CLI/MCP, use-case, observability, and Kubernetes guides; and updated `docs/release.md` to reflect all 38 embedded CO-RE eBPF programs and ARM64 QEMU verification.
- **Helm chart version bump (`deploy/helm/syn4ps3/{Chart,values}.yaml`)**:
  Bumped chart version and default image tag to `0.9.1` / `v0.9.1` so the published GHCR OCI chart (`oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3`) ships with the updated documentation.

### Fixed

- **MCP integration config CLI flag (`deploy/integrations/mcp/{syn4ps3-mcp-config.json,README.md}`)**:
  Corrected `--key-file` to `--auth-key-file` across both MCP stdio profiles to match `syn4ps3 mcp-serve --help`.
- **Helm chart README nodeSelector domain & GitOps annotation target (`deploy/helm/syn4ps3/README.md`)**:
  Fixed the escaped nodeSelector example to use `syn4ps3.66723067.io/lsm=enforced` and clarified with a YAML snippet that GitOps `syn4ps3.66723067.io/*` annotations belong on workload Pods/Deployments rather than `sys.podAnnotations` on the DaemonSet.

## [0.9.0] - 2026-12-16

### Added

- **GitOps Kubernetes pod-annotation policy routing (`internal/sysmeta/{k8s_watcher,resolver}.go`, `cmd/syn4ps3/sys.go`)**:
  Extended `--k8s-auto` to parse `syn4ps3.66723067.io/model-slot` (`0..3`), `syn4ps3.66723067.io/enforce` (`audit|lsm|signal-stop|signal-kill`), `syn4ps3.66723067.io/conf-threshold` (`0..255`), and `syn4ps3.66723067.io/policy-mask`, automatically upserting and pruning pinned `sys_cg_policy_map` entries as pods start, change annotations, or terminate.
- **Custom CA & mTLS support for the durable alert sink (`internal/sysmeta/sink.go`, `cmd/syn4ps3/sys.go`, `deploy/helm/syn4ps3/`)**:
  Added `--alert-sink-ca`, `--alert-sink-cert`, `--alert-sink-key`, and `--alert-sink-insecure-skip-verify` on `sys-serve` plus `sys.alertSink.tlsSecretName` secret mounts in the Helm chart, with unit-tested TLS 1.2+ mutual authentication (`TestAlertSinkMTLSDelivery`).
- **Zero-touch Helm v3 install, `helm test` hook, CI flag-parity gate & OCI chart publishing (`deploy/helm/syn4ps3/`, `.github/workflows/{ci,container}.yml`)**:
  Bundled a byte-synced default model ConfigMap (`sys.model.createConfigMap: true`, overridable via `sys.model.existingConfigMap`), added a `helm test` Pod checking `/healthz` and `/metrics`, gated every PR in CI with `helm lint`, full-toggle YAML parsing, and 24/24 CLI `--flag` parity against `sys-serve --help`, and added automated OCI Helm chart publishing (`oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3`) on version tags.
- **Live `io_uring` submission probe & strict cgroup-scoped 5/5 OOD blind benchmark (`scripts/test_sys_redteam.sh`, `scripts/eval_sys_blind.sh`, `testdata/v2_sys_model.json`)**:
  Added a raw-syscall `io_uring_setup` + `IORING_OP_OPENAT`/`IORING_OP_CONNECT` probe (zero `liburing` dependency, graceful `ENOSYS` skip) proving `sys_tp_io_uring_submit` fires live in `test_sys_redteam.sh` Check 6 (`16` SQEs) and `eval_sys_blind.sh` Attack 5/5; retrained Slot 0 (`testdata/v2_sys_model.json`, byte-synced to Helm) with 17 IAT columns (`f10, f48..f63`) masked to zero (`shifts=8,6,6`), achieving `0.00%` (`0/500`) cgroup-scoped blind benign FP, `5/5` unseen OOD attacks caught (including first-hit `memfd`, host `unshare`, 50ms slow-drip `nginx->python3` cred-exfil, `ptrace`, and `io_uring`), `0/600` high-conf baseline FP, `99.58%–100%` real corpus recall, and `667/667` wall-clock ECS `@timestamp` lines (`BLIND_EVAL_OK`).

### Fixed

- **Wall-clock UTC `@timestamp` & `container.image.name` in ECS/OCSF alerts (`internal/sysmeta/{ktime,ocsf}.go`, `cmd/syn4ps3/sys.go`)**:
  Anchored monotonic kernel `bpf_ktime_get_ns()` timestamps to host boot time (`KtimeToWallTime`), fixing `1970-01-01` timestamps observed live on GKE, and emitted `container.image.name` from `WorkloadMeta.Image` in both ECS 8.11 and OCSF v1.1 alerts.
- **Container-namespace-safe autopilot `(dev, ino)` resolution & active cgroup policy flag (`internal/bpf/sys_loader.go`, `internal/sysmeta/autopilot.go`, `cmd/syn4ps3/sys.go`)**:
  Added `ResolvePIDExeInode` (`os.Stat("/proc/<pid>/exe")` without host symlink lookup) wired into `Autopilot.ObserveWithInode`/`OnPromoteInodes`, eliminating host `lstat` failures for containerized binaries, and forced `SysCGPolicyFlagActive` centrally in `cgroupPolicyToBPF` so every `SetCgroupPolicyPinned` entry is active in BPF.
- **Fast pre-filter outbound-connection risk signature & Helm live-GKE template fixes (`bpf/sys_core.h`, `deploy/helm/syn4ps3/templates/{prometheusrule,daemonset-sys}.yaml`)**:
  Mixed `sys_u32_bucket(ps->sock_connect_count)` into `sys_risk_sig_part3` (38/38 CO-RE programs verified on x86_64 Linux 7.0 and ARM64 Linux 6.8 QEMU `ARM64_KERNEL_PROOF_OK`, max `sys` stack `72 B`, zero `r11`) so outbound exfiltration bursts after sensitive file reads always re-evaluate the MLP; fixed `PrometheusRule` YAML quoting and `DaemonSet` `--autopilot-max-deny` / `--alert-sink-auth-env` / `pubkeyKey` template args caught during live GKE `helm upgrade`.

## [0.8.0] - 2026-12-15

### Added

- **Kernel signal fidelity closures & 24th `sys` CO-RE program (`bpf/sys_core.h`, `bpf/sys_v2.c`, `internal/bpf/sys_loader.go`, 38 total CO-RE programs)**:
  Added parent-directory-aware sensitive path matching in `sys_lsm_file_open` (`etc/{shadow,gshadow,sudoers}`, `proc/kallsyms`, `dev/kmem`, `<pid>|self/mem`), eliminating basename false positives while preserving credential-exfil fidelity; added the parent-to-child service-to-shell role mismatch flag (`SYS_PFLAG_SHELL_FROM_SVC`, `f29=120`) in `sys_tp_exec` / `sys_lsm_bprm` for network/database services spawning shells or scripting/transfer tools; and added the post-setup `io_uring` submission tracepoint (`sys_tp_io_uring_submit` on `tracepoint/io_uring/io_uring_submit_req`, best-effort optional when `CONFIG_IO_URING` is absent) tracking async `CONNECT`, `OPENAT`, `OPENAT2`, `SOCKET`, and `URING_CMD` opcodes (max `sys` stack frame `72 B`, zero `r11`, verified 38/38 on x86_64 Linux 7.0 and ARM64 Linux 6.8 QEMU `ARM64_KERNEL_PROOF_OK`).
- **Live in-cluster Kubernetes pod watcher (`--k8s-auto`) & staged audit-to-LSM autopilot (`--autopilot`) (`internal/sysmeta/{k8s_watcher,autopilot}.go`, `cmd/syn4ps3/sys.go`, `internal/metrics/prometheus.go`)**:
  Added a zero-dependency stdlib HTTPS/TLS node-scoped pod informer populating `WorkloadMeta.Image` and pod metadata without external K8s client dependencies, plus a per-cgroup soak controller that records observed benign `(dev, ino)` binaries, promotes clean cgroups to `SysEnforceLSM`, and automatically reverts to audit on `lsm_deny` spikes without flapping; exposes `syn4ps3_sys_autopilot_{promotions,reversions}_total`.
- **Durable non-blocking alert sink with bounded disk spool (`internal/sysmeta/sink.go`, `--alert-sink-*`, `--alert-spool-*`)**:
  Added a non-blocking delivery worker supporting `webhook` (NDJSON), `elastic-bulk` (`/_bulk`), and `otlp` HTTP/JSON with bounded `spool.ndjson` outage persistence (default 16 MiB), FIFO replay, exponential backoff, and Prometheus counters `syn4ps3_sys_sink_{delivered,spooled,errors}_total`.
- **Specialized 4-slot workload models & independent blind benchmark (`testdata/v2_sys_model_{jit,strict}.json`, `scripts/eval_sys_blind.sh`, `make eval-sys-blind`)**:
  Added JIT/compiler-tolerant slot-1 (`v2_sys_model_jit.json`) and strict ingress/DB slot-2 (`v2_sys_model_strict.json`) models with automated gates in `internal/nn/sys_calibration_test.go`; added `make eval-sys-blind` exercising unseen off-the-shelf benign workloads (`go test`, `python3 sqlite3+multiprocessing`, `openssl speed`, `git`, local `http.server`) and 4 out-of-distribution attacks (`memfd`, CLI `unshare`, `nginx->python3` cred-exfil, ctypes `ptrace`) with live autopilot promotion and durable HTTP ECS sink verification (`0.26%–0.54%` blind benign FP across 15k–33k evaluations, 4/4 OOD attacks caught, `BLIND_EVAL_OK`).
- **Production Helm v3 chart & Elastic / MCP integration packs (`deploy/helm/syn4ps3/`, `deploy/integrations/{elastic,mcp}/`)**:
  Added a Helm v3 chart with least-privilege RBAC, GKE-proven DaemonSet security context, `ServiceMonitor`, and `PrometheusRule` (7 `syn4ps3_sys` alerts); Elastic 9.x ECS index template + 3 Elastic Security detection rules; and a 20-tool MCP stdio config and defensive containment runbook.

### Fixed

- **Quantized `sys` Softmax logit calibration (`testdata/v2_sys_model.json`, `internal/nn/sys_calibration_test.go`)**:
  Re-quantized `testdata/v2_sys_model.json` with `--calib` (`shift3` calibrated from `10` to `6`), lifting `examples/05-kernel-event-guard` attack confidences from `34.9%–61.2%` to `95.3%–100.0%` (all `>= 220` threshold) while preserving `0/600` benign workstation baseline FP and `98.8%–100%` real 8-class corpus recall.
- **Release smoke check & corpus decoy alignment (`tools/release/smoke.sh`, `scripts/eval_sys_corpus.sh`)**:
  Updated `tools/release/smoke.sh` to verify all 38 CO-RE programs and placed `eval_sys_corpus.sh` Phase 7 decoys under `etc/{shadow,sudoers}` to match parent-dir-aware `sys_lsm_file_open`.

## [0.7.0] - 2026-12-15

### Added

- **Per-cgroup multi-model & policy routing (`bpf/sys_v2.c`, `sys_cg_policy_map`, `syn4ps3 sys-cg-policy`, MCP `sys_cg_policy`)**:
  Added `struct sys_cgroup_policy` (8 B) in 1,024-entry `BPF_MAP_TYPE_HASH` `sys_cg_policy_map` (15 `sys` BPF maps, `SYS_MAX_MODELS=4`, max stack frame still `72 B`, verified on x86_64 Linux 7.0 and ARM64 Linux 6.8 QEMU `ARM64_KERNEL_PROOF_OK`) so individual cgroups/pods route to distinct model slots (`0..3`) and independent enforcement modes, policy masks, and confidence thresholds via CLI `sys-cg-policy` / `--model-slot` (49 CLI / 14 `sys-*`) and MCP `sys_cg_policy` (20 MCP tools).
- **Process-tree lineage & OCSF v1.1 / Elastic ECS 8.11 alert formatters (`internal/sysmeta/{lineage,ocsf}.go`, `--alert-format json|ocsf|ecs`, `--lineage`)**:
  Walks `/proc/<pid>/{stat,exe,cmdline}` up to 6 ancestors and emits OCSF Detection Findings (`class_uid: 2004`) or Elastic ECS 8.11 JSONL alerts enriched with process ancestry and Kubernetes pod/container metadata.
- **Monotonic anti-rollback epoch in `"SYNS"` v2 envelopes & swarm replay rejection (`internal/nn/sys_sign.go`, `internal/swarm/worker.go`)**:
  Added 80-byte `"SYNS"` v2 binary header signing `header[0:16] || rawModel` with a little-endian `uint64` monotonic epoch (`--epoch` on `sys-sign`, `--min-epoch` on `sys-verify-sig`/`sys-serve`/`sys-swap`, `--sys-min-epoch`/`--sys-sign-epoch` on `swarm-node`); swarm workers enforce monotonic epoch floors and reject older validly-signed replays (`SysReplayRejects()`).
- **Full 8/8-class real kernel corpus & PyTorch QAT confusion-matrix gate (`scripts/eval_sys_corpus.sh`, `testdata/v2_sys_real_corpus.csv`, `internal/nn/sys_calibration_test.go`)**:
  Added live Phase 1 `priv_escalation` capture probe (`probe_privesc`), expanding `testdata/v2_sys_real_corpus.csv` to 1,193 real post-trigger Linux 7.0 kernel vectors across all 8/8 classes (`0..7`). Recalibrated `testdata/v2_sys_model.json` achieves 0/600 workstation benign FP, 0/246 full & 0/72 30%-split real benign FP, 94.12%–100% full / 96.67%–100% 30%-split recall across all 7 real attack classes (`1..7`), 640/640 unseen synthetic recall, and 10/10 on `examples/05-kernel-event-guard`.
- **Live red-team bypass suite & multi-node swarm E2E (`scripts/test_sys_redteam.sh`, `scripts/test_sys_swarm.sh`, `make test-sys-redteam`, `make test-sys-swarm`)**:
  Proves live LRU fork/exit churn resilience, fast-filter slow-drip escalation + OCSF output, `"SYNS"` v2 anti-rollback epoch rejection, live `sys-cg-policy` / `sys-quarantine` map mutations, and two-node `swarm-node` signed `SYNK` hot-swap (`active_slot 0 -> 1`) + epoch-1 rollback rejection.

### Fixed

- **Zero-third-party-deps `pkg/syn4ps3` SDK contract (`internal/swarm/worker.go`, `cmd/syn4ps3/swarm.go`, `Makefile`)**:
  Decoupled `internal/swarm` from `internal/bpf` (injecting BPF hot-swap and canary stats callbacks from `cmd/syn4ps3/swarm.go`), keeping `pkg/syn4ps3` 100% Go stdlib and enforcing the check inside `make release-gate`.
- **Live GKE Ubuntu containerd DaemonSet compatibility (`deploy/k8s/daemonset-sys.yaml`) & 37-program release smoke check (`tools/release/smoke.sh`)**:
  Validated live on GKE `v1.36.6-gke.1146000` (`Ubuntu 24.04.5 LTS / 6.8.0-1066-gke`, `privileged: false`, `/healthz` 200, 1,563 live events, 0 errors/drops): added `appArmorProfile: Unconfined`, `seccompProfile: Unconfined`, `runAsUser: 0`, `DAC_OVERRIDE`, `SYS_RESOURCE`, and `/sys/kernel/tracing` mount; updated `tools/release/smoke.sh` to verify all 37 CO-RE programs.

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
